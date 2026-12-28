// Package provision defines the on-disk implant configuration shared by the
// operator CLI (writer) and the implant (reader).
package provision

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/cyberstrike/cyberstrike/internal/shaping"
	"github.com/flynn/noise"
)

type ImplantConfig struct {
	ListenerID      string `json:"listener_id"`
	ServerURL       string `json:"server_url"`
	ImplantUUID     string `json:"implant_uuid"`
	KeyID           string `json:"key_id"`
	PrivateKey      string `json:"private_key"`
	ServerPublicKey string `json:"server_public_key"`
	SleepSec        uint32 `json:"sleep_sec"`
	JitterPct       uint32 `json:"jitter_pct"`
	KillDateUnix    int64  `json:"kill_date_unix"`
	// MaxConcurrentTasks bounds how many capabilities execute simultaneously.
	// Zero selects the implant default (4).
	MaxConcurrentTasks uint32 `json:"max_concurrent_tasks,omitempty"`

	// Endpoints is the ordered primary/backup endpoint list. When empty the
	// legacy ServerURL is used as the single direct endpoint.
	Endpoints []EndpointConfig `json:"endpoints,omitempty"`
	// Edge enables L1 shaped transport over an edge gateway.
	Edge *EdgeClientConfig `json:"edge,omitempty"`
}

// EndpointConfig is one carrier endpoint.
type EndpointConfig struct {
	URL       string `json:"url"`
	Transport string `json:"transport,omitempty"` // edge|http|ws
	Priority  uint32 `json:"priority,omitempty"`
}

// EdgeClientConfig holds the per-listener L1 gate key and compiled shaping
// profiles embedded into an edge-mode payload.
type EdgeClientConfig struct {
	GateKey  string              `json:"gate_key"`
	Profiles []EdgeProfileConfig `json:"profiles"`
}

// EdgeProfileConfig is one versioned L1 shaping profile.
type EdgeProfileConfig struct {
	Version uint32          `json:"version"`
	Spec    shaping.Profile `json:"spec"`
}

// EdgeGateKey decodes the L1 gate key.
func (c ImplantConfig) EdgeGateKey() ([]byte, error) {
	if c.Edge == nil {
		return nil, nil
	}
	key, err := base64.StdEncoding.DecodeString(c.Edge.GateKey)
	if err != nil {
		return nil, fmt.Errorf("provision: decode edge gate key: %w", err)
	}
	if len(key) != 32 {
		return nil, errors.New("provision: edge gate key must be 32 bytes")
	}
	return key, nil
}

// KillDateReached reports whether the configured death date has passed.
func (c ImplantConfig) KillDateReached(now time.Time) bool {
	return c.KillDateUnix > 0 && now.Unix() > c.KillDateUnix
}

func (c ImplantConfig) StaticKey() (noise.DHKey, error) {
	priv, err := base64.StdEncoding.DecodeString(c.PrivateKey)
	if err != nil {
		return noise.DHKey{}, fmt.Errorf("provision: decode private key: %w", err)
	}
	if len(priv) != 32 {
		return noise.DHKey{}, errors.New("provision: private key must be 32 bytes")
	}
	return noise.DHKey{Private: priv, Public: publicFromPrivate(priv)}, nil
}

func publicFromPrivate(priv []byte) []byte {
	// Noise DH25519 private keys are clamped ed25519 scalar seeds; the public
	// key is not stored in the config, so recompute it via a throwaway keypair
	// is impossible without the original scalar semantics. Instead the writer
	// stores the public key inside PrivateKey only when needed; here we derive
	// using curve25519.X25519.
	pub, err := x25519Public(priv)
	if err != nil {
		return nil
	}
	return pub
}

func (c ImplantConfig) PeerStatic() ([]byte, error) {
	pub, err := base64.StdEncoding.DecodeString(c.ServerPublicKey)
	if err != nil {
		return nil, fmt.Errorf("provision: decode server public key: %w", err)
	}
	if len(pub) != 32 {
		return nil, errors.New("provision: server public key must be 32 bytes")
	}
	return pub, nil
}

func ParseConfig(data []byte) (ImplantConfig, error) {
	var cfg ImplantConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return ImplantConfig{}, fmt.Errorf("provision: parse config: %w", err)
	}
	if (strings.TrimSpace(cfg.ServerURL) == "" && len(cfg.Endpoints) == 0) ||
		strings.TrimSpace(cfg.ImplantUUID) == "" ||
		strings.TrimSpace(cfg.KeyID) == "" || strings.TrimSpace(cfg.ListenerID) == "" {
		return ImplantConfig{}, errors.New("provision: config missing required fields")
	}
	for i := range cfg.Endpoints {
		cfg.Endpoints[i].URL = strings.TrimRight(strings.TrimSpace(cfg.Endpoints[i].URL), "/")
		if cfg.Endpoints[i].URL == "" {
			return ImplantConfig{}, errors.New("provision: endpoint url is empty")
		}
		if cfg.Endpoints[i].Transport == "" {
			if cfg.Edge != nil {
				cfg.Endpoints[i].Transport = "edge"
			} else {
				cfg.Endpoints[i].Transport = "http"
			}
		}
	}
	if cfg.Edge != nil {
		key, err := cfg.EdgeGateKey()
		if err != nil {
			return ImplantConfig{}, err
		}
		clear(key)
		if len(cfg.Edge.Profiles) == 0 {
			return ImplantConfig{}, errors.New("provision: edge config requires at least one profile")
		}
		for i := range cfg.Edge.Profiles {
			if err := cfg.Edge.Profiles[i].Spec.Normalize(); err != nil {
				return ImplantConfig{}, fmt.Errorf("provision: edge profile[%d]: %w", i, err)
			}
		}
	}
	if cfg.SleepSec == 0 {
		cfg.SleepSec = 1
	}
	if cfg.JitterPct == 0 {
		cfg.JitterPct = 10
	}
	if cfg.MaxConcurrentTasks > 32 {
		return ImplantConfig{}, errors.New("provision: max_concurrent_tasks must be <= 32")
	}
	return cfg, nil
}

func LoadConfig(path string) (ImplantConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return ImplantConfig{}, fmt.Errorf("provision: read config: %w", err)
	}
	return ParseConfig(data)
}

// MarshalConfig returns the compact JSON embedded into built payloads.
func MarshalConfig(cfg ImplantConfig) ([]byte, error) {
	return json.Marshal(cfg)
}

func SaveConfig(path string, cfg ImplantConfig) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil && filepath.Dir(path) != "." {
		return err
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o600)
}
