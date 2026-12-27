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
	if strings.TrimSpace(cfg.ServerURL) == "" || strings.TrimSpace(cfg.ImplantUUID) == "" ||
		strings.TrimSpace(cfg.KeyID) == "" || strings.TrimSpace(cfg.ListenerID) == "" {
		return ImplantConfig{}, errors.New("provision: config missing required fields")
	}
	if cfg.SleepSec == 0 {
		cfg.SleepSec = 1
	}
	if cfg.JitterPct == 0 {
		cfg.JitterPct = 10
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
