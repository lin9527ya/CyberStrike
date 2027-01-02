// Package provision defines the on-disk implant configuration shared by the
// operator CLI (writer) and the implant (reader).
package provision

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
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
	// ServerKeyEpoch is the Teamserver static key epoch the embedded
	// ServerPublicKey belongs to. Zero is treated as epoch 1.
	ServerKeyEpoch uint32 `json:"server_key_epoch,omitempty"`
	// ColdRootPublicKey is the offline cold-root Ed25519 verify key (standard
	// base64, 32 bytes) used to authenticate ServerKeyUpdate control frames.
	// Empty means the implant cannot adopt rotated server keys.
	ColdRootPublicKey string `json:"cold_root_public_key,omitempty"`
	SleepSec          uint32 `json:"sleep_sec"`
	JitterPct         uint32 `json:"jitter_pct"`
	// CheckinDelaySec inserts a quiet period between process start and the
	// first network handshake (the first Noise_IK check-in). Zero disables it.
	// Bounded by MaxCheckinDelaySec to avoid an unbounded accidental delay.
	CheckinDelaySec uint32 `json:"checkin_delay_sec,omitempty"`
	// DripDelayMs inserts a pause between 64 KiB memory/file write chunks
	// during BOF/BOF-PE loading and native Ghost core staging. Zero disables.
	DripDelayMs uint32 `json:"drip_delay_ms,omitempty"`
	// EnvGuard selects the optional startup anti-analysis guard
	// ("" / "off" disabled, "debugger", "sandbox", "strict"). When a guard
	// triggers, the implant exits silently before the check-in delay and any
	// network activity. The --self-test path skips the guard. Off is the
	// default and is omitted from marshaled configs.
	EnvGuard string `json:"env_guard,omitempty"`
	// IndirectSyscall routes Windows/amd64 BOF/BOF-PE loader memory
	// operations through ntdll indirect syscall stubs instead of kernel32
	// Virtual* APIs. Ignored on non-Windows targets; default false.
	IndirectSyscall bool `json:"indirect_syscall,omitempty"`
	// TelemetryEvasion patches user-mode ETW write exports (ntdll) and, when
	// amsi.dll is already loaded, AMSI scan/open exports at startup on
	// Windows/amd64. Ignored elsewhere; default false.
	TelemetryEvasion bool `json:"telemetry_evasion,omitempty"`
	// ApiUnhook restores modified ntdll export entry bytes from the clean
	// on-disk ntdll.dll at startup on Windows/amd64. Ignored elsewhere;
	// default false.
	ApiUnhook bool `json:"api_unhook,omitempty"`
	// CallStackSpoof additionally pushes two ntdll return addresses in the
	// Windows/amd64 indirect syscall stubs (requires indirect_syscall).
	CallStackSpoof bool `json:"call_stack_spoof,omitempty"`
	// TextSelfEncrypt enables Linux Ghost shared-core main-module executable
	// segment encryption during deep idle sleep (opt-in; requires the
	// --ghost-native Linux shared core; no-op on other platforms/profiles).
	TextSelfEncrypt bool  `json:"text_self_encrypt,omitempty"`
	KillDateUnix    int64 `json:"kill_date_unix"`
	// MaxConcurrentTasks bounds how many capabilities execute simultaneously.
	// Zero selects the implant default (4).
	MaxConcurrentTasks uint32 `json:"max_concurrent_tasks,omitempty"`
	// RekeyAfterSec / RekeyAfterBytes bound how long or how much traffic one
	// transport may carry before the implant initiates a rekey handshake on
	// its own. Zero selects the defaults (DefaultRekeyAfterSec /
	// DefaultRekeyAfterBytes).
	RekeyAfterSec   uint32 `json:"rekey_after_sec,omitempty"`
	RekeyAfterBytes uint64 `json:"rekey_after_bytes,omitempty"`
	// TLSFingerprint optionally configures controllable outer-TLS ClientHello
	// knobs (ALPN, versions, TLS 1.2 cipher/curve order, SNI, tickets, HTTP/2).
	TLSFingerprint *TLSFingerprintConfig `json:"tls_fingerprint,omitempty"`
	// ProxyURL is an optional outbound proxy URL (http://, https://,
	// socks5://, socks5h://) with optional userinfo credentials. When set,
	// HTTP/WS/TCP/DoH/edge dials egress through the proxy instead of
	// connecting directly. Never log or record this value verbatim.
	ProxyURL string `json:"proxy_url,omitempty"`

	// Endpoints is the ordered primary/backup endpoint list. When empty the
	// legacy ServerURL is used as the single direct endpoint.
	Endpoints []EndpointConfig `json:"endpoints,omitempty"`
	// Edge enables L1 shaped transport over an edge gateway.
	Edge *EdgeClientConfig `json:"edge,omitempty"`
	// Beacon enables direct beacon-level L1 shaping using a listener shaping
	// profile and gate key, without routing through an edge gateway.
	Beacon *BeaconShapingConfig `json:"beacon_shaping,omitempty"`
	// ConfigPath is the on-disk config path used by the implant to persist
	// rotated server static keys across restarts. Never serialized into config.
	ConfigPath string `json:"-"`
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

// BeaconShapingConfig is the optional direct beacon-level shaping profile.
// The Workhorse rewrites HTTP/WS requests through Spec (JSON envelope, path,
// method, headers and gate token) and decodes shaped responses itself.
type BeaconShapingConfig struct {
	GateKey string          `json:"gate_key"`
	Version uint32          `json:"version,omitempty"`
	Spec    shaping.Profile `json:"spec"`
}

// GateKeyBytes decodes the beacon L1 gate key.
func (b BeaconShapingConfig) GateKeyBytes() ([]byte, error) {
	key, err := base64.StdEncoding.DecodeString(b.GateKey)
	if err != nil {
		return nil, fmt.Errorf("provision: decode beacon gate key: %w", err)
	}
	if len(key) != 32 {
		return nil, errors.New("provision: beacon gate key must be 32 bytes")
	}
	return key, nil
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

const (
	// DefaultRekeyAfterSec and DefaultRekeyAfterBytes are the implant-side
	// transport rekey thresholds used when the config leaves them zero.
	DefaultRekeyAfterSec   = 6 * 60 * 60
	DefaultRekeyAfterBytes = 64 << 20
	// MaxCheckinDelaySec bounds the optional pre-check-in quiet period.
	MaxCheckinDelaySec = 3600
	// MaxDripDelayMs bounds the optional inter-chunk Drip Loading pause.
	MaxDripDelayMs = 1000
	// EnvGuard modes (most permissive to strictest). See EnvGuard field.
	EnvGuardOff      = "off"
	EnvGuardDebugger = "debugger"
	EnvGuardSandbox  = "sandbox"
	EnvGuardStrict   = "strict"
)

// NormalizeEnvGuard validates and canonicalizes an env_guard mode. Empty and
// "off" both normalize to EnvGuardOff.
func NormalizeEnvGuard(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", EnvGuardOff:
		return EnvGuardOff, nil
	case EnvGuardDebugger:
		return EnvGuardDebugger, nil
	case EnvGuardSandbox:
		return EnvGuardSandbox, nil
	case EnvGuardStrict:
		return EnvGuardStrict, nil
	default:
		return "", fmt.Errorf("provision: env_guard must be off|debugger|sandbox|strict")
	}
}

// EnvGuardMode returns the canonical guard mode (off when unset).
func (c ImplantConfig) EnvGuardMode() string {
	if strings.TrimSpace(c.EnvGuard) == "" {
		return EnvGuardOff
	}
	return c.EnvGuard
}

// EffectiveRekeyAfterSec returns the implant-initiated rekey age threshold.
func (c ImplantConfig) EffectiveRekeyAfterSec() uint32 {
	if c.RekeyAfterSec == 0 {
		return DefaultRekeyAfterSec
	}
	return c.RekeyAfterSec
}

// EffectiveRekeyAfterBytes returns the implant-initiated rekey byte threshold.
func (c ImplantConfig) EffectiveRekeyAfterBytes() uint64 {
	if c.RekeyAfterBytes == 0 {
		return DefaultRekeyAfterBytes
	}
	return c.RekeyAfterBytes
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

// PeerStaticEpoch returns the embedded Teamserver static key epoch, treating
// an unset field as epoch 1 (the pre-rotation format).
func (c ImplantConfig) PeerStaticEpoch() uint32 {
	if c.ServerKeyEpoch == 0 {
		return 1
	}
	return c.ServerKeyEpoch
}

// ColdRootKey decodes the optional cold-root Ed25519 verify key. A missing
// field returns (nil, nil): the implant simply ignores server key updates.
func (c ImplantConfig) ColdRootKey() (ed25519.PublicKey, error) {
	raw := strings.TrimSpace(c.ColdRootPublicKey)
	if raw == "" {
		return nil, nil
	}
	pub, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		return nil, fmt.Errorf("provision: decode cold root public key: %w", err)
	}
	if len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("provision: cold root public key must be 32 bytes")
	}
	return ed25519.PublicKey(pub), nil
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
	if _, err := cfg.PeerStatic(); err != nil {
		return ImplantConfig{}, err
	}
	if _, err := cfg.ColdRootKey(); err != nil {
		return ImplantConfig{}, err
	}
	if cfg.TLSFingerprint != nil {
		if err := cfg.TLSFingerprint.Validate(); err != nil {
			return ImplantConfig{}, fmt.Errorf("provision: %w", err)
		}
	}
	for i := range cfg.Endpoints {
		cfg.Endpoints[i].URL = strings.TrimRight(strings.TrimSpace(cfg.Endpoints[i].URL), "/")
		if cfg.Endpoints[i].URL == "" {
			return ImplantConfig{}, errors.New("provision: endpoint url is empty")
		}
		if cfg.Endpoints[i].Transport == "" {
			lower := strings.ToLower(cfg.Endpoints[i].URL)
			switch {
			case cfg.Edge != nil:
				cfg.Endpoints[i].Transport = "edge"
			case strings.HasPrefix(lower, "tcp://"):
				cfg.Endpoints[i].Transport = "tcp"
			case strings.HasPrefix(lower, "doh://"), strings.HasPrefix(lower, "dohs://"), strings.HasPrefix(lower, "doh+http://"):
				cfg.Endpoints[i].Transport = "doh"
			case strings.HasPrefix(lower, "dns://"):
				cfg.Endpoints[i].Transport = "dns"
			case strings.HasPrefix(lower, "ws://"), strings.HasPrefix(lower, "wss://"):
				cfg.Endpoints[i].Transport = "ws"
			default:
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
	if cfg.Beacon != nil {
		if cfg.Edge != nil {
			return ImplantConfig{}, errors.New("provision: edge and beacon_shaping are mutually exclusive")
		}
		key, err := cfg.Beacon.GateKeyBytes()
		if err != nil {
			return ImplantConfig{}, err
		}
		clear(key)
		if err := cfg.Beacon.Spec.Normalize(); err != nil {
			return ImplantConfig{}, fmt.Errorf("provision: beacon_shaping profile: %w", err)
		}
		if len(cfg.Beacon.Spec.Paths) == 0 || len(cfg.Beacon.Spec.Methods) == 0 {
			return ImplantConfig{}, errors.New("provision: beacon_shaping profile requires method and path")
		}
		if cfg.Beacon.Version == 0 {
			cfg.Beacon.Version = 1
		}
	}
	if cfg.SleepSec == 0 {
		cfg.SleepSec = 1
	}
	if cfg.JitterPct == 0 {
		cfg.JitterPct = 10
	}
	if cfg.CheckinDelaySec > MaxCheckinDelaySec {
		return ImplantConfig{}, fmt.Errorf("provision: checkin_delay_sec must be <= %d", MaxCheckinDelaySec)
	}
	if cfg.DripDelayMs > MaxDripDelayMs {
		return ImplantConfig{}, fmt.Errorf("provision: drip_delay_ms must be <= %d", MaxDripDelayMs)
	}
	envGuard, err := NormalizeEnvGuard(cfg.EnvGuard)
	if err != nil {
		return ImplantConfig{}, err
	}
	if envGuard == EnvGuardOff {
		cfg.EnvGuard = ""
	} else {
		cfg.EnvGuard = envGuard
	}
	if cfg.MaxConcurrentTasks > 32 {
		return ImplantConfig{}, errors.New("provision: max_concurrent_tasks must be <= 32")
	}
	if cfg.RekeyAfterSec > 30*24*60*60 {
		return ImplantConfig{}, errors.New("provision: rekey_after_sec must be <= 30 days")
	}
	if raw := strings.TrimSpace(cfg.ProxyURL); raw != "" {
		u, err := url.Parse(raw)
		if err != nil {
			return ImplantConfig{}, fmt.Errorf("provision: parse proxy_url: %w", err)
		}
		switch strings.ToLower(u.Scheme) {
		case "http", "https", "socks5", "socks5h":
		default:
			return ImplantConfig{}, fmt.Errorf("provision: unsupported proxy_url scheme %q", u.Scheme)
		}
		if u.Host == "" {
			return ImplantConfig{}, errors.New("provision: proxy_url missing host")
		}
		if _, _, err := net.SplitHostPort(u.Host); err != nil {
			return ImplantConfig{}, errors.New("provision: proxy_url host must include a port")
		}
		cfg.ProxyURL = raw
	} else {
		cfg.ProxyURL = ""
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
