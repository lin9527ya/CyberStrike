package provision

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cyberstrike/cyberstrike/internal/shaping"
)

func TestSaveLoadConfig(t *testing.T) {
	cfg := ImplantConfig{
		ListenerID: "l1", ServerURL: "http://127.0.0.1:8080", ImplantUUID: "i1", KeyID: "k1",
		PrivateKey:      "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		ServerPublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		SleepSec:        1, JitterPct: 10,
	}
	path := filepath.Join(t.TempDir(), "implant.json")
	if err := SaveConfig(path, cfg); err != nil {
		t.Fatalf("save: %v", err)
	}
	got, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if got.ImplantUUID != cfg.ImplantUUID || got.ListenerID != cfg.ListenerID {
		t.Fatalf("roundtrip mismatch: %+v", got)
	}
	if _, err := got.StaticKey(); err != nil {
		t.Fatalf("static key: %v", err)
	}
}

func TestRekeyThresholdDefaultsAndRoundTrip(t *testing.T) {
	cfg := ImplantConfig{
		ListenerID: "l1", ServerURL: "http://127.0.0.1:8080", ImplantUUID: "i1", KeyID: "k1",
		PrivateKey:      "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		ServerPublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
	}
	if cfg.EffectiveRekeyAfterSec() != DefaultRekeyAfterSec {
		t.Fatalf("default rekey sec = %d", cfg.EffectiveRekeyAfterSec())
	}
	if cfg.EffectiveRekeyAfterBytes() != DefaultRekeyAfterBytes {
		t.Fatalf("default rekey bytes = %d", cfg.EffectiveRekeyAfterBytes())
	}
	cfg.RekeyAfterSec = 2
	cfg.RekeyAfterBytes = 4096
	path := filepath.Join(t.TempDir(), "implant.json")
	if err := SaveConfig(path, cfg); err != nil {
		t.Fatalf("save: %v", err)
	}
	got, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if got.EffectiveRekeyAfterSec() != 2 || got.EffectiveRekeyAfterBytes() != 4096 {
		t.Fatalf("roundtrip rekey thresholds = (%d, %d)", got.EffectiveRekeyAfterSec(), got.EffectiveRekeyAfterBytes())
	}
	cfg.RekeyAfterSec = 31 * 24 * 60 * 60
	data, _ := MarshalConfig(cfg)
	if _, err := ParseConfig(data); err == nil {
		t.Fatal("rekey_after_sec above 30 days should be rejected")
	}
}

func TestCheckinDelayConfigRoundTripAndBounds(t *testing.T) {
	cfg := ImplantConfig{
		ListenerID: "l1", ServerURL: "http://127.0.0.1:8080", ImplantUUID: "i1", KeyID: "k1",
		PrivateKey:      "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		ServerPublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		CheckinDelaySec: 12,
	}
	path := filepath.Join(t.TempDir(), "implant.json")
	if err := SaveConfig(path, cfg); err != nil {
		t.Fatalf("save: %v", err)
	}
	got, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if got.CheckinDelaySec != 12 {
		t.Fatalf("checkin_delay_sec roundtrip = %d, want 12", got.CheckinDelaySec)
	}
	zero := cfg
	zero.CheckinDelaySec = 0
	if data, err := MarshalConfig(zero); err != nil || strings.Contains(string(data), "checkin_delay_sec") {
		t.Fatalf("zero checkin delay should be omitted: data=%s err=%v", data, err)
	}
	maxCfg := cfg
	maxCfg.CheckinDelaySec = MaxCheckinDelaySec
	data, _ := MarshalConfig(maxCfg)
	if _, err := ParseConfig(data); err != nil {
		t.Fatalf("max checkin delay rejected: %v", err)
	}
	tooBig := cfg
	tooBig.CheckinDelaySec = MaxCheckinDelaySec + 1
	data, _ = MarshalConfig(tooBig)
	if _, err := ParseConfig(data); err == nil || !strings.Contains(err.Error(), "checkin_delay_sec") {
		t.Fatalf("checkin_delay_sec above max accepted: err=%v", err)
	}
}

func TestEnvGuardConfigRoundTripAndValidation(t *testing.T) {
	cfg := ImplantConfig{
		ListenerID: "l1", ServerURL: "http://127.0.0.1:8080", ImplantUUID: "i1", KeyID: "k1",
		PrivateKey:      "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		ServerPublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		EnvGuard:        " Strict ",
	}
	data, err := MarshalConfig(cfg)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	got, err := ParseConfig(data)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if got.EnvGuard != EnvGuardStrict || got.EnvGuardMode() != EnvGuardStrict {
		t.Fatalf("env_guard roundtrip = %q (%q), want strict", got.EnvGuard, got.EnvGuardMode())
	}
	for _, mode := range []string{"debugger", "sandbox", "strict"} {
		cfg.EnvGuard = mode
		data, _ = MarshalConfig(cfg)
		got, err := ParseConfig(data)
		if err != nil || got.EnvGuard != mode {
			t.Fatalf("env_guard %q roundtrip = %q err=%v", mode, got.EnvGuard, err)
		}
	}
	offCfg := cfg
	offCfg.EnvGuard = "off"
	data, _ = MarshalConfig(offCfg)
	got, err = ParseConfig(data)
	if err != nil {
		t.Fatalf("off parse: %v", err)
	}
	if got.EnvGuard != "" || got.EnvGuardMode() != EnvGuardOff {
		t.Fatalf("off env_guard normalized to %q mode=%q", got.EnvGuard, got.EnvGuardMode())
	}
	if data, err := MarshalConfig(got); err != nil || strings.Contains(string(data), "env_guard") {
		t.Fatalf("off env_guard should be omitted: data=%s err=%v", data, err)
	}
	bad := cfg
	bad.EnvGuard = "paranoid"
	data, _ = MarshalConfig(bad)
	if _, err := ParseConfig(data); err == nil || !strings.Contains(err.Error(), "env_guard") {
		t.Fatalf("invalid env_guard accepted: err=%v", err)
	}
}

func TestIndirectSyscallConfigRoundTrip(t *testing.T) {
	cfg := ImplantConfig{
		ListenerID: "l1", ServerURL: "http://127.0.0.1:8080", ImplantUUID: "i1", KeyID: "k1",
		PrivateKey:      "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		ServerPublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		IndirectSyscall: true,
	}
	data, err := MarshalConfig(cfg)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	got, err := ParseConfig(data)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if !got.IndirectSyscall {
		t.Fatalf("indirect_syscall roundtrip = false, want true")
	}
	cfg.IndirectSyscall = false
	data, _ = MarshalConfig(cfg)
	if strings.Contains(string(data), "indirect_syscall") {
		t.Fatalf("false indirect_syscall should be omitted: %s", data)
	}
}

func TestTelemetryEvasionConfigRoundTrip(t *testing.T) {
	cfg := ImplantConfig{
		ListenerID: "l1", ServerURL: "http://127.0.0.1:8080", ImplantUUID: "i1", KeyID: "k1",
		PrivateKey:       "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		ServerPublicKey:  "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		TelemetryEvasion: true,
	}
	data, err := MarshalConfig(cfg)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	got, err := ParseConfig(data)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if !got.TelemetryEvasion {
		t.Fatalf("telemetry_evasion roundtrip = false, want true")
	}
	cfg.TelemetryEvasion = false
	data, _ = MarshalConfig(cfg)
	if strings.Contains(string(data), "telemetry_evasion") {
		t.Fatalf("false telemetry_evasion should be omitted: %s", data)
	}
}

func TestApiUnhookConfigRoundTrip(t *testing.T) {
	cfg := ImplantConfig{
		ListenerID: "l1", ServerURL: "http://127.0.0.1:8080", ImplantUUID: "i1", KeyID: "k1",
		PrivateKey:      "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		ServerPublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		ApiUnhook:       true,
	}
	data, err := MarshalConfig(cfg)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	got, err := ParseConfig(data)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if !got.ApiUnhook {
		t.Fatalf("api_unhook roundtrip = false, want true")
	}
	cfg.ApiUnhook = false
	data, _ = MarshalConfig(cfg)
	if strings.Contains(string(data), "api_unhook") {
		t.Fatalf("false api_unhook should be omitted: %s", data)
	}
}

func TestCallStackSpoofConfigRoundTrip(t *testing.T) {
	cfg := ImplantConfig{
		ListenerID: "l1", ServerURL: "http://127.0.0.1:8080", ImplantUUID: "i1", KeyID: "k1",
		PrivateKey:      "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		ServerPublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		CallStackSpoof:  true,
	}
	data, err := MarshalConfig(cfg)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	got, err := ParseConfig(data)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if !got.CallStackSpoof {
		t.Fatalf("call_stack_spoof roundtrip = false, want true")
	}
	cfg.CallStackSpoof = false
	data, _ = MarshalConfig(cfg)
	if strings.Contains(string(data), "call_stack_spoof") {
		t.Fatalf("false call_stack_spoof should be omitted: %s", data)
	}
}

func TestTextSelfEncryptConfigRoundTrip(t *testing.T) {
	cfg := ImplantConfig{
		ListenerID: "l1", ServerURL: "http://127.0.0.1:8080", ImplantUUID: "i1", KeyID: "k1",
		PrivateKey:      "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		ServerPublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		TextSelfEncrypt: true,
	}
	data, err := MarshalConfig(cfg)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if !strings.Contains(string(data), `"text_self_encrypt":true`) {
		t.Fatalf("text_self_encrypt missing from config: %s", data)
	}
	got, err := ParseConfig(data)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if !got.TextSelfEncrypt {
		t.Fatalf("text_self_encrypt roundtrip = false, want true")
	}
	cfg.TextSelfEncrypt = false
	data, _ = MarshalConfig(cfg)
	if strings.Contains(string(data), "text_self_encrypt") {
		t.Fatalf("false text_self_encrypt should be omitted: %s", data)
	}
}

func TestDripDelayConfigRoundTripAndBounds(t *testing.T) {
	cfg := ImplantConfig{
		ListenerID: "l1", ServerURL: "http://127.0.0.1:8080", ImplantUUID: "i1", KeyID: "k1",
		PrivateKey:      "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		ServerPublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		DripDelayMs:     25,
	}
	path := filepath.Join(t.TempDir(), "implant.json")
	if err := SaveConfig(path, cfg); err != nil {
		t.Fatalf("save: %v", err)
	}
	got, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if got.DripDelayMs != 25 {
		t.Fatalf("drip_delay_ms roundtrip = %d, want 25", got.DripDelayMs)
	}
	zero := cfg
	zero.DripDelayMs = 0
	if data, err := MarshalConfig(zero); err != nil || strings.Contains(string(data), "drip_delay_ms") {
		t.Fatalf("zero drip delay should be omitted: data=%s err=%v", data, err)
	}
	maxCfg := cfg
	maxCfg.DripDelayMs = MaxDripDelayMs
	data, _ := MarshalConfig(maxCfg)
	if _, err := ParseConfig(data); err != nil {
		t.Fatalf("max drip delay rejected: %v", err)
	}
	tooBig := cfg
	tooBig.DripDelayMs = MaxDripDelayMs + 1
	data, _ = MarshalConfig(tooBig)
	if _, err := ParseConfig(data); err == nil || !strings.Contains(err.Error(), "drip_delay_ms") {
		t.Fatalf("drip_delay_ms above max accepted: err=%v", err)
	}
}

func TestServerKeyEpochAndColdRootRoundTrip(t *testing.T) {
	rootPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cfg := ImplantConfig{
		ListenerID: "l1", ServerURL: "http://127.0.0.1:8080", ImplantUUID: "i1", KeyID: "k1",
		PrivateKey:        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		ServerPublicKey:   "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		ServerKeyEpoch:    3,
		ColdRootPublicKey: base64.StdEncoding.EncodeToString(rootPub),
	}
	if cfg.PeerStaticEpoch() != 3 {
		t.Fatalf("PeerStaticEpoch = %d, want 3", cfg.PeerStaticEpoch())
	}
	key, err := cfg.ColdRootKey()
	if err != nil || string(key) != string(rootPub) {
		t.Fatalf("ColdRootKey = %x, %v", key, err)
	}
	path := filepath.Join(t.TempDir(), "implant.json")
	if err := SaveConfig(path, cfg); err != nil {
		t.Fatalf("save: %v", err)
	}
	got, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if got.ServerKeyEpoch != 3 || got.ColdRootPublicKey != cfg.ColdRootPublicKey || got.PeerStaticEpoch() != 3 {
		t.Fatalf("roundtrip rotation fields = %+v", got)
	}
	// Unset epoch means the legacy epoch 1, and an empty cold-root key means
	// the implant simply cannot verify key updates.
	legacy := ImplantConfig{
		ListenerID: "l1", ServerURL: "http://127.0.0.1:8080", ImplantUUID: "i1", KeyID: "k1",
		PrivateKey:      "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		ServerPublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
	}
	if legacy.PeerStaticEpoch() != 1 {
		t.Fatalf("legacy PeerStaticEpoch = %d, want 1", legacy.PeerStaticEpoch())
	}
	if key, err := legacy.ColdRootKey(); err != nil || key != nil {
		t.Fatalf("legacy ColdRootKey = %v, %v", key, err)
	}
	// Invalid cold-root key lengths and missing peer static key are rejected.
	bad := cfg
	bad.ColdRootPublicKey = base64.StdEncoding.EncodeToString([]byte("short"))
	data, _ := MarshalConfig(bad)
	if _, err := ParseConfig(data); err == nil {
		t.Fatal("short cold_root_public_key accepted")
	}
	bad = cfg
	bad.ServerPublicKey = ""
	data, _ = MarshalConfig(bad)
	if _, err := ParseConfig(data); err == nil {
		t.Fatal("missing server_public_key accepted")
	}
}

func TestParseConfigAcceptsWebSocketAndMixedEndpoints(t *testing.T) {
	cfg := ImplantConfig{
		ListenerID: "l1", ServerURL: "ws://127.0.0.1:8080", ImplantUUID: "i1", KeyID: "k1",
		PrivateKey:      "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		ServerPublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		Endpoints: []EndpointConfig{
			{URL: "wss://edge.example.test/ws/", Transport: "ws", Priority: 0},
			{URL: "ws://127.0.0.1:8080/", Priority: 1},
		},
	}
	data, err := MarshalConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseConfig(data)
	if err != nil {
		t.Fatalf("parse ws config: %v", err)
	}
	if got.ServerURL != "ws://127.0.0.1:8080" {
		t.Fatalf("ServerURL = %q", got.ServerURL)
	}
	if len(got.Endpoints) != 2 {
		t.Fatalf("endpoints = %+v", got.Endpoints)
	}
	if got.Endpoints[0].URL != "wss://edge.example.test/ws" || got.Endpoints[0].Transport != "ws" {
		t.Fatalf("endpoint[0] = %+v", got.Endpoints[0])
	}
	// A ws:// endpoint without an explicit transport still parses; transport
	// selection happens in the Workhorse client by URL scheme.
	if got.Endpoints[1].URL != "ws://127.0.0.1:8080" {
		t.Fatalf("endpoint[1] url = %q", got.Endpoints[1].URL)
	}
}

func TestParseConfigBeaconShapingValidationAndCarrierEndpoints(t *testing.T) {
	validProfile := shaping.Profile{
		Hosts:   []string{"127.0.0.1"},
		Methods: []string{"POST"},
		Paths:   []string{"/api/v2/sync"},
		Gate: shaping.GateSpec{
			TokenIn: shaping.TokenInHeader, TokenHeader: "X-Trace",
			TokenPrefix: "tr-", WindowSec: 120, SkewSlices: 1,
		},
		Upstream:   shaping.UpstreamSpec{ExtraFields: map[string]any{"app": "sync"}},
		Downstream: shaping.DownstreamSpec{},
		Chaff:      shaping.ChaffSpec{MinBytes: 8, MaxBytes: 24, Alphabet: shaping.AlphabetAlnum},
	}
	base := ImplantConfig{
		ListenerID: "l1", ServerURL: "http://127.0.0.1:8080", ImplantUUID: "i1", KeyID: "k1",
		PrivateKey:      "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		ServerPublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		Endpoints: []EndpointConfig{
			{URL: "tcp://127.0.0.1:7447"},
			{URL: "doh://127.0.0.1:8443"},
			{URL: "ws://127.0.0.1:8080/v1/ws"},
		},
		Beacon: &BeaconShapingConfig{
			GateKey: base64.StdEncoding.EncodeToString(make([]byte, 32)),
			Version: 2, Spec: validProfile,
		},
	}
	data, err := MarshalConfig(base)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseConfig(data)
	if err != nil {
		t.Fatalf("parse beacon config: %v", err)
	}
	if got.Beacon == nil || got.Beacon.Version != 2 || got.Beacon.Spec.Methods[0] != "POST" {
		t.Fatalf("beacon config = %+v", got.Beacon)
	}
	if got.Endpoints[0].Transport != "tcp" || got.Endpoints[1].Transport != "doh" || got.Endpoints[2].Transport != "ws" {
		t.Fatalf("endpoint transports = %+v", got.Endpoints)
	}

	// Invalid beacon gate key and invalid profile are rejected at parse time.
	bad := base
	bad.Beacon = &BeaconShapingConfig{GateKey: base64.StdEncoding.EncodeToString([]byte("short")), Spec: validProfile}
	data, _ = MarshalConfig(bad)
	if _, err := ParseConfig(data); err == nil {
		t.Fatal("short beacon gate key accepted")
	}
	badProfile := validProfile
	badProfile.Hosts = nil
	bad.Beacon = &BeaconShapingConfig{GateKey: base64.StdEncoding.EncodeToString(make([]byte, 32)), Spec: badProfile}
	data, _ = MarshalConfig(bad)
	if _, err := ParseConfig(data); err == nil {
		t.Fatal("invalid beacon profile accepted")
	}
	// Beacon and edge shaping cannot be combined.
	both := base
	both.Edge = &EdgeClientConfig{GateKey: base64.StdEncoding.EncodeToString(make([]byte, 32)), Profiles: []EdgeProfileConfig{{Version: 1, Spec: validProfile}}}
	data, _ = MarshalConfig(both)
	if _, err := ParseConfig(data); err == nil {
		t.Fatal("beacon + edge config accepted")
	}
	// Zero version normalizes to 1.
	zero := base
	zero.Beacon = &BeaconShapingConfig{GateKey: base64.StdEncoding.EncodeToString(make([]byte, 32)), Spec: validProfile}
	data, _ = MarshalConfig(zero)
	got, err = ParseConfig(data)
	if err != nil || got.Beacon.Version != 1 {
		t.Fatalf("normalized beacon version = %+v err=%v", got.Beacon, err)
	}
}

func TestParseConfigProxyURLValidation(t *testing.T) {
	base := `{"listener_id":"l1","server_url":"http://127.0.0.1:8080","implant_uuid":"i1","key_id":"k1",` +
		`"private_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","server_public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="`
	for _, tc := range []struct {
		proxy string
		ok    bool
	}{
		{"http://127.0.0.1:8080", true},
		{"https://user:pass@proxy.example:8443", true},
		{"socks5://127.0.0.1:1080", true},
		{"socks5h://u:p@127.0.0.1:1080", true},
		{"socks4://127.0.0.1:1080", false},
		{"http://127.0.0.1", false},
		{"http://", false},
	} {
		raw := base
		if tc.proxy != "" {
			raw += `,"proxy_url":"` + tc.proxy + `"`
		}
		raw += `}`
		if _, err := ParseConfig([]byte(raw)); (err == nil) != tc.ok {
			t.Fatalf("proxy %q: err=%v, want ok=%v", tc.proxy, err, tc.ok)
		}
	}
	cfg := ImplantConfig{
		ListenerID: "l1", ServerURL: "http://127.0.0.1:8080", ImplantUUID: "i1", KeyID: "k1",
		PrivateKey:      "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		ServerPublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		ProxyURL:        "  http://127.0.0.1:8080  ",
	}
	data, err := MarshalConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseConfig(data)
	if err != nil {
		t.Fatal(err)
	}
	if got.ProxyURL != "http://127.0.0.1:8080" {
		t.Fatalf("ProxyURL = %q", got.ProxyURL)
	}
}
