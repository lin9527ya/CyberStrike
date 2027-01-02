// Package buildfactory implements the M5 build & adversarial verification
// coordinator. It compiles declarative BuildSpecs into mutated payloads,
// runs static hygiene preflight and an isolated network-free self-test
// sandbox, returns structured diagnostics and commits payload lineage.
package buildfactory

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"github.com/cyberstrike/cyberstrike/internal/provision"
	"gopkg.in/yaml.v3"
)

type Spec struct {
	SpecVersion  string           `yaml:"spec_version" json:"spec_version"`
	ListenerID   string           `yaml:"listener_id" json:"listener_id"`
	ServerURL    string           `yaml:"server_url,omitempty" json:"server_url,omitempty"`
	EdgeURLs     []string         `yaml:"edge_urls,omitempty" json:"edge_urls,omitempty"`
	Target       TargetSpec       `yaml:"target" json:"target"`
	Source       string           `yaml:"source,omitempty" json:"source,omitempty"`
	Template     TemplateSpec     `yaml:"template,omitempty" json:"template,omitempty"`
	Mutation     MutationSpec     `yaml:"mutation,omitempty" json:"mutation,omitempty"`
	Verification VerificationSpec `yaml:"verification,omitempty" json:"verification,omitempty"`
	Hygiene      HygieneSpec      `yaml:"hygiene,omitempty" json:"hygiene,omitempty"`
	SleepSec     uint32           `yaml:"sleep_sec,omitempty" json:"sleep_sec,omitempty"`
	JitterPct    uint32           `yaml:"jitter_pct,omitempty" json:"jitter_pct,omitempty"`
	// CheckinDelaySec is the optional quiet period before the first network
	// handshake (0 disables; bounded by provision.MaxCheckinDelaySec).
	CheckinDelaySec uint32 `yaml:"checkin_delay_sec,omitempty" json:"checkin_delay_sec,omitempty"`
	// DripDelayMs pauses between 64 KiB write chunks during BOF/BOF-PE
	// loading and Ghost core staging (0 disables; bounded by MaxDripDelayMs).
	DripDelayMs uint32 `yaml:"drip_delay_ms,omitempty" json:"drip_delay_ms,omitempty"`
	// EnvGuard optionally enables the startup anti-analysis guard
	// (off|debugger|sandbox|strict; empty/off disables).
	EnvGuard string `yaml:"env_guard,omitempty" json:"env_guard,omitempty"`
	// IndirectSyscall enables Windows/amd64 indirect syscall routing for
	// BOF/BOF-PE loader memory operations.
	IndirectSyscall bool `yaml:"indirect_syscall,omitempty" json:"indirect_syscall,omitempty"`
	// TelemetryEvasion enables Windows/amd64 user-mode ETW/AMSI patching.
	TelemetryEvasion bool `yaml:"telemetry_evasion,omitempty" json:"telemetry_evasion,omitempty"`
	// ApiUnhook enables Windows/amd64 ntdll export entry restoration.
	ApiUnhook bool `yaml:"api_unhook,omitempty" json:"api_unhook,omitempty"`
	// CallStackSpoof enables return-address chain spoofing for indirect syscalls.
	CallStackSpoof bool `yaml:"call_stack_spoof,omitempty" json:"call_stack_spoof,omitempty"`
	// TextSelfEncrypt enables Linux Ghost shared-core deep-sleep .text
	// encryption (opt-in; Linux Ghost native shared core only).
	TextSelfEncrypt bool   `yaml:"text_self_encrypt,omitempty" json:"text_self_encrypt,omitempty"`
	KillDateHours   uint32 `yaml:"kill_date_hours,omitempty" json:"kill_date_hours,omitempty"`
}

type TargetSpec struct {
	GOOS     string   `yaml:"goos,omitempty" json:"goos,omitempty"`
	GOARCH   string   `yaml:"goarch,omitempty" json:"goarch,omitempty"`
	Ghost    bool     `yaml:"ghost,omitempty" json:"ghost,omitempty"`
	Features []string `yaml:"features,omitempty" json:"features,omitempty"`
	// ImplantLang selects the Workhorse implementation. Only "rust" is
	// supported; empty defaults to "rust" (requires cargo + implant/workhorse-rs).
	// The legacy Go build path was removed in Phase 2.
	ImplantLang string `yaml:"implant_lang,omitempty" json:"implant_lang,omitempty"`
	// RustTarget optionally selects a cargo target triple.
	RustTarget string `yaml:"rust_target,omitempty" json:"rust_target,omitempty"`
}

type MutationSpec struct {
	Level int   `yaml:"level,omitempty" json:"level,omitempty"`
	Seed  int64 `yaml:"seed,omitempty" json:"seed,omitempty"`
	// LabFault is an explicit test hook used to verify the sandbox diagnostic
	// path ("crash" makes the self-test panic). It is accepted only when
	// AllowLabFault is set by the test harness; production builds reject it.
	LabFault string `yaml:"lab_fault,omitempty" json:"lab_fault,omitempty"`
	// AllowLabFault is a non-serialized test-only gate. Callers must request
	// it explicitly (e.g. unit/e2e harness compiles with this flag); it is
	// never persisted or accepted from user YAML.
	AllowLabFault bool `yaml:"-" json:"-"`
}

type VerificationSpec struct {
	TimeoutSec  uint32       `yaml:"timeout_sec,omitempty" json:"timeout_sec,omitempty"`
	MaxAttempts uint32       `yaml:"max_attempts,omitempty" json:"max_attempts,omitempty"`
	Behavior    BehaviorSpec `yaml:"behavior,omitempty" json:"behavior,omitempty"`
}

// BehaviorSpec configures the isolated behavior-verification scorecard entry.
// ExpectedMarkers defaults to "self-test ok" when empty; ForbiddenMarkers are
// rejected in both stdout and stderr; MaxDurationMS bounds wall-clock runtime.
type BehaviorSpec struct {
	ExpectedMarkers  []string `yaml:"expected_markers,omitempty" json:"expected_markers,omitempty"`
	ForbiddenMarkers []string `yaml:"forbidden_markers,omitempty" json:"forbidden_markers,omitempty"`
	MaxDurationMS    uint32   `yaml:"max_duration_ms,omitempty" json:"max_duration_ms,omitempty"`
}

// TemplateSpec selects a native C or ASM template instead of the Rust
// Workhorse build. Empty Name keeps the default Rust Workhorse pipeline.
// Supported names: "c-stage0" (or "c") and "asm-stub" (or "asm").
type TemplateSpec struct {
	Name     string `yaml:"name,omitempty" json:"name,omitempty"`
	Compiler string `yaml:"compiler,omitempty" json:"compiler,omitempty"`
}

type HygieneSpec struct {
	ForbiddenStrings []string      `yaml:"forbidden_strings,omitempty" json:"forbidden_strings,omitempty"`
	ForbiddenDomains []string      `yaml:"forbidden_domains,omitempty" json:"forbidden_domains,omitempty"`
	Rules            []HygieneRule `yaml:"rules,omitempty" json:"rules,omitempty"`
	// YaraRules is the private YARA-subset signature suite evaluated during
	// static preflight. Each rule may be inline source ("rule name { ... }").
	YaraRules []YaraRule `yaml:"yara_rules,omitempty" json:"yara_rules,omitempty"`
}

// YaraRule is one private detection rule. Source uses the supported YARA
// subset (text/hex strings, nocase/wide, any/all/N of them, and/or/not).
type YaraRule struct {
	Name     string `yaml:"name,omitempty" json:"name,omitempty"`
	Source   string `yaml:"source" json:"source"`
	Severity string `yaml:"severity,omitempty" json:"severity,omitempty"`
}

type HygieneRule struct {
	ID       string `yaml:"id" json:"id"`
	Pattern  string `yaml:"pattern" json:"pattern"`
	Severity string `yaml:"severity,omitempty" json:"severity,omitempty"`
}

// Check is one preflight/sandbox scorecard entry.
type Check struct {
	ID       string         `json:"id"`
	Status   string         `json:"status"` // PASS | WARN | FAIL | SKIPPED
	Detail   string         `json:"detail,omitempty"`
	Evidence map[string]any `json:"evidence,omitempty"`
}

// Scorecard is the structured build diagnostic report.
type Scorecard struct {
	Passed          bool     `json:"passed"`
	Target          string   `json:"target"`
	Seed            int64    `json:"seed"`
	Attempt         int      `json:"attempt"`
	MutationSummary string   `json:"mutation_summary,omitempty"`
	Checks          []Check  `json:"checks"`
	Diagnostics     []string `json:"diagnostics,omitempty"`
	DurationMS      int64    `json:"duration_ms"`
}

func (s *Scorecard) Add(c Check) { s.Checks = append(s.Checks, c) }

func (s *Scorecard) Failed() bool {
	for _, c := range s.Checks {
		if c.Status == "FAIL" {
			return true
		}
	}
	return false
}

func (s *Scorecard) HasFailure(id string) bool {
	for _, c := range s.Checks {
		if c.ID == id && c.Status == "FAIL" {
			return true
		}
	}
	return false
}

// ParseSpec decodes YAML and normalizes defaults + seed.
func ParseSpec(data []byte) (Spec, error) {
	return parseSpec(data, false)
}

// ParseSpecWithLabFault is ParseSpec with the explicit test-harness gate that
// permits mutation.lab_fault. Production callers must use ParseSpec so
// lab_fault stays rejected unless a lab harness opts in out of band.
func ParseSpecWithLabFault(data []byte, allowLabFault bool) (Spec, error) {
	return parseSpec(data, allowLabFault)
}

func parseSpec(data []byte, allowLabFault bool) (Spec, error) {
	var spec Spec
	if err := yaml.Unmarshal(data, &spec); err != nil {
		return Spec{}, fmt.Errorf("buildfactory: parse spec yaml: %w", err)
	}
	spec.Mutation.AllowLabFault = allowLabFault
	if err := spec.Normalize(); err != nil {
		return Spec{}, err
	}
	return spec, nil
}

func randomSeed() (int64, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 0, err
	}
	n := int64(binary.LittleEndian.Uint64(b[:]) & 0x7fffffffffffffff)
	if n == 0 {
		n = 1
	}
	return n, nil
}

// Normalize fills defaults and validates the recipe.
func (s *Spec) Normalize() error {
	if s.SpecVersion == "" {
		s.SpecVersion = "1"
	}
	if s.SpecVersion != "1" {
		return fmt.Errorf("buildfactory: unsupported spec_version %q", s.SpecVersion)
	}
	s.ListenerID = strings.TrimSpace(s.ListenerID)
	if s.ListenerID == "" {
		return errors.New("buildfactory: listener_id is required")
	}
	if s.Target.GOOS == "" {
		s.Target.GOOS = runtime.GOOS
	}
	if s.Target.GOARCH == "" {
		s.Target.GOARCH = runtime.GOARCH
	}
	s.Target.GOOS = strings.ToLower(strings.TrimSpace(s.Target.GOOS))
	s.Target.GOARCH = strings.ToLower(strings.TrimSpace(s.Target.GOARCH))
	switch s.Target.GOOS {
	case "linux", "windows":
	default:
		return fmt.Errorf("buildfactory: unsupported target goos %q", s.Target.GOOS)
	}
	if s.Target.GOARCH != "amd64" {
		return fmt.Errorf("buildfactory: unsupported target goarch %q", s.Target.GOARCH)
	}
	s.Target.ImplantLang = strings.ToLower(strings.TrimSpace(s.Target.ImplantLang))
	if s.Target.ImplantLang == "" {
		s.Target.ImplantLang = "rust"
	}
	if s.Target.ImplantLang == "go" {
		return errors.New("buildfactory: target.implant_lang=go is no longer supported (Go build path removed); use rust")
	}
	if s.Target.ImplantLang != "rust" {
		return fmt.Errorf("buildfactory: unsupported target.implant_lang %q (only rust is supported)", s.Target.ImplantLang)
	}
	if s.Source == "" {
		s.Source = "."
	}
	if s.Mutation.Level < 0 || s.Mutation.Level > 3 {
		return fmt.Errorf("buildfactory: mutation.level must be 0..3, got %d", s.Mutation.Level)
	}
	if s.Mutation.LabFault != "" {
		if !s.Mutation.AllowLabFault {
			return errors.New("buildfactory: lab_fault is forbidden in production builds")
		}
		if s.Mutation.LabFault != "crash" {
			return fmt.Errorf("buildfactory: unsupported lab_fault %q", s.Mutation.LabFault)
		}
	}
	if s.Mutation.Seed == 0 {
		seed, err := randomSeed()
		if err != nil {
			return err
		}
		s.Mutation.Seed = seed
	}
	if s.Mutation.Seed < 0 {
		return errors.New("buildfactory: mutation.seed must be positive")
	}
	if s.Verification.TimeoutSec == 0 {
		s.Verification.TimeoutSec = 15
	}
	if s.Verification.TimeoutSec > 300 {
		return errors.New("buildfactory: verification.timeout_sec must be <= 300")
	}
	if s.Verification.MaxAttempts == 0 {
		s.Verification.MaxAttempts = 1
	}
	if s.Verification.MaxAttempts > 5 {
		return errors.New("buildfactory: verification.max_attempts must be <= 5")
	}
	if s.SleepSec == 0 {
		s.SleepSec = 1
	}
	if s.JitterPct == 0 {
		s.JitterPct = 10
	}
	if s.CheckinDelaySec > provision.MaxCheckinDelaySec {
		return fmt.Errorf("buildfactory: checkin_delay_sec must be <= %d", provision.MaxCheckinDelaySec)
	}
	if s.DripDelayMs > provision.MaxDripDelayMs {
		return fmt.Errorf("buildfactory: drip_delay_ms must be <= %d", provision.MaxDripDelayMs)
	}
	envGuard, err := provision.NormalizeEnvGuard(s.EnvGuard)
	if err != nil {
		return fmt.Errorf("buildfactory: %w", err)
	}
	if envGuard == provision.EnvGuardOff {
		s.EnvGuard = ""
	} else {
		s.EnvGuard = envGuard
	}
	if s.KillDateHours == 0 {
		s.KillDateHours = 168
	}
	if s.KillDateHours > 24*365 {
		return errors.New("buildfactory: kill_date_hours is unreasonable")
	}
	for i, raw := range s.EdgeURLs {
		raw = strings.TrimRight(strings.TrimSpace(raw), "/")
		if raw == "" {
			return errors.New("buildfactory: empty edge_urls entry")
		}
		s.EdgeURLs[i] = raw
	}
	switch strings.ToLower(strings.TrimSpace(s.Template.Name)) {
	case "":
		s.Template.Name = ""
	case "c", "c-stage0":
		s.Template.Name = TemplateCStage0
	case "asm", "asm-stub":
		s.Template.Name = TemplateASMStub
	default:
		return fmt.Errorf("buildfactory: unsupported template %q (supported: c-stage0, asm-stub)", s.Template.Name)
	}
	s.Template.Compiler = strings.TrimSpace(s.Template.Compiler)
	if len(s.Template.Compiler) > 512 || strings.ContainsAny(s.Template.Compiler, "\r\n\x00") {
		return errors.New("buildfactory: template.compiler is invalid")
	}
	for i, marker := range s.Verification.Behavior.ExpectedMarkers {
		s.Verification.Behavior.ExpectedMarkers[i] = strings.TrimSpace(marker)
	}
	for i, marker := range s.Verification.Behavior.ForbiddenMarkers {
		s.Verification.Behavior.ForbiddenMarkers[i] = strings.TrimSpace(marker)
	}
	if s.Verification.Behavior.MaxDurationMS > s.Verification.TimeoutSec*1000 {
		return errors.New("buildfactory: verification.behavior.max_duration_ms exceeds verification.timeout_sec")
	}
	for i := range s.Hygiene.YaraRules {
		rule := &s.Hygiene.YaraRules[i]
		rule.Name = strings.TrimSpace(rule.Name)
		if strings.TrimSpace(rule.Source) == "" {
			return fmt.Errorf("buildfactory: yara rule %d has empty source", i+1)
		}
		rule.Severity = strings.ToLower(strings.TrimSpace(rule.Severity))
		if rule.Severity == "" {
			rule.Severity = "fail"
		}
		if rule.Severity != "fail" && rule.Severity != "warn" {
			return fmt.Errorf("buildfactory: yara rule %q severity must be fail|warn", rule.Name)
		}
	}
	if len(s.Hygiene.YaraRules) > 0 {
		if _, err := CompileYaraRules(s.Hygiene.YaraRules); err != nil {
			return fmt.Errorf("buildfactory: yara rules invalid: %w", err)
		}
	}
	for i := range s.Hygiene.Rules {
		rule := &s.Hygiene.Rules[i]
		rule.ID = strings.TrimSpace(rule.ID)
		if rule.ID == "" {
			rule.ID = fmt.Sprintf("rule-%d", i+1)
		}
		if strings.TrimSpace(rule.Pattern) == "" {
			return fmt.Errorf("buildfactory: hygiene rule %s has empty pattern", rule.ID)
		}
		if _, err := regexp.Compile(rule.Pattern); err != nil {
			return fmt.Errorf("buildfactory: hygiene rule %s invalid regex: %w", rule.ID, err)
		}
		rule.Severity = strings.ToLower(strings.TrimSpace(rule.Severity))
		if rule.Severity == "" {
			rule.Severity = "fail"
		}
		if rule.Severity != "fail" && rule.Severity != "warn" {
			return fmt.Errorf("buildfactory: hygiene rule %s severity must be fail|warn", rule.ID)
		}
	}
	for i, d := range s.Hygiene.ForbiddenDomains {
		s.Hygiene.ForbiddenDomains[i] = strings.ToLower(strings.TrimSpace(d))
	}
	return nil
}

func (s Spec) SourceRoot() (string, error) {
	abs, err := filepath.Abs(s.Source)
	if err != nil {
		return "", err
	}
	info, err := os.Stat(abs)
	if err != nil {
		return "", fmt.Errorf("buildfactory: source %s: %w", abs, err)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("buildfactory: source %s is not a directory", abs)
	}
	if _, err := os.Stat(filepath.Join(abs, "implant", "workhorse-rs", "Cargo.toml")); err != nil {
		return "", fmt.Errorf("buildfactory: source %s does not contain implant/workhorse-rs/Cargo.toml", abs)
	}
	return abs, nil
}

// RawSpecJSON returns a JSON snapshot of a normalized spec, including the
// lab-only fault flag only when set (never for real builds).
func RawSpecJSON(spec Spec, scorecard *Scorecard) ([]byte, error) {
	payload := map[string]any{"spec": spec}
	if scorecard != nil {
		payload["scorecard"] = scorecard
	}
	return json.Marshal(payload)
}
