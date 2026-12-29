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

	"gopkg.in/yaml.v3"
)

type Spec struct {
	SpecVersion   string           `yaml:"spec_version" json:"spec_version"`
	ListenerID    string           `yaml:"listener_id" json:"listener_id"`
	ServerURL     string           `yaml:"server_url,omitempty" json:"server_url,omitempty"`
	EdgeURLs      []string         `yaml:"edge_urls,omitempty" json:"edge_urls,omitempty"`
	Target        TargetSpec       `yaml:"target" json:"target"`
	Source        string           `yaml:"source,omitempty" json:"source,omitempty"`
	Mutation      MutationSpec     `yaml:"mutation,omitempty" json:"mutation,omitempty"`
	Verification  VerificationSpec `yaml:"verification,omitempty" json:"verification,omitempty"`
	Hygiene       HygieneSpec      `yaml:"hygiene,omitempty" json:"hygiene,omitempty"`
	SleepSec      uint32           `yaml:"sleep_sec,omitempty" json:"sleep_sec,omitempty"`
	JitterPct     uint32           `yaml:"jitter_pct,omitempty" json:"jitter_pct,omitempty"`
	KillDateHours uint32           `yaml:"kill_date_hours,omitempty" json:"kill_date_hours,omitempty"`
}

type TargetSpec struct {
	GOOS     string   `yaml:"goos,omitempty" json:"goos,omitempty"`
	GOARCH   string   `yaml:"goarch,omitempty" json:"goarch,omitempty"`
	Ghost    bool     `yaml:"ghost,omitempty" json:"ghost,omitempty"`
	Features []string `yaml:"features,omitempty" json:"features,omitempty"`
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
	TimeoutSec  uint32 `yaml:"timeout_sec,omitempty" json:"timeout_sec,omitempty"`
	MaxAttempts uint32 `yaml:"max_attempts,omitempty" json:"max_attempts,omitempty"`
}

type HygieneSpec struct {
	ForbiddenStrings []string      `yaml:"forbidden_strings,omitempty" json:"forbidden_strings,omitempty"`
	ForbiddenDomains []string      `yaml:"forbidden_domains,omitempty" json:"forbidden_domains,omitempty"`
	Rules            []HygieneRule `yaml:"rules,omitempty" json:"rules,omitempty"`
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
	var spec Spec
	if err := yaml.Unmarshal(data, &spec); err != nil {
		return Spec{}, fmt.Errorf("buildfactory: parse spec yaml: %w", err)
	}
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
	if _, err := os.Stat(filepath.Join(abs, "implant", "workhorse")); err != nil {
		return "", fmt.Errorf("buildfactory: source %s does not contain implant/workhorse", abs)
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
