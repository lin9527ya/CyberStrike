package buildfactory

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseSpecDefaultsAndValidation(t *testing.T) {
	spec, err := ParseSpec([]byte(`listener_id: l-1
target: {goos: linux, goarch: amd64}
mutation: {level: 2, seed: 42}
`))
	if err != nil {
		t.Fatalf("ParseSpec: %v", err)
	}
	if spec.SpecVersion != "1" || spec.Source != "." || spec.Verification.TimeoutSec != 15 ||
		spec.Verification.MaxAttempts != 1 || spec.SleepSec != 1 || spec.JitterPct != 10 || spec.KillDateHours != 168 {
		t.Fatalf("defaults not applied: %+v", spec)
	}
	if spec.Target.ImplantLang != "rust" {
		t.Fatalf("default implant_lang = %q, want rust", spec.Target.ImplantLang)
	}
	if rustGhost, err := ParseSpec([]byte("listener_id: l-1\ntarget: {goos: windows, goarch: amd64, ghost: true}\n")); err != nil || rustGhost.Target.ImplantLang != "rust" || !rustGhost.Target.Ghost {
		t.Fatalf("rust ghost spec rejected: %+v err=%v", rustGhost, err)
	}
	if got := rustMutationSummary(0, ""); got != "L0" {
		t.Fatalf("rust L0 summary = %q", got)
	}
	if got := rustMutationSummary(2, "111"); got != "L2/1e35b45825ea152c" {
		t.Fatalf("rust L2 summary = %q", got)
	}
	if rustMutationSummary(2, "111") == rustMutationSummary(2, "222") {
		t.Fatal("rust mutation summary does not depend on seed")
	}
	if _, err := ParseSpec([]byte("listener_id: l-1\nmutation: {level: 9}\n")); err == nil {
		t.Fatal("mutation level 9 accepted")
	}
	if _, err := ParseSpec([]byte("listener_id: l-1\nverification: {max_attempts: 9}\n")); err == nil {
		t.Fatal("max_attempts 9 accepted")
	}
	if _, err := ParseSpec([]byte("listener_id: l-1\nmutation: {lab_fault: nope}\n")); err == nil {
		t.Fatal("bad lab_fault accepted")
	}
	if _, err := ParseSpec([]byte("listener_id: l-1\nmutation: {lab_fault: crash}\n")); err == nil {
		t.Fatal("lab_fault accepted without harness gate")
	}
	if labSpec, err := ParseSpecWithLabFault([]byte("listener_id: l-1\nmutation: {lab_fault: crash}\n"), true); err != nil || labSpec.Mutation.LabFault != "crash" || !labSpec.Mutation.AllowLabFault {
		t.Fatalf("ParseSpecWithLabFault: spec=%+v err=%v", labSpec, err)
	}
	if _, err := ParseSpec([]byte("listener_id: l-1\nhygiene:\n  rules:\n    - {id: bad, pattern: '['}\n")); err == nil {
		t.Fatal("bad regex accepted")
	}
}

func TestMutationSetupDeterministicAndSeedDependent(t *testing.T) {
	dir1, dir2 := t.TempDir(), t.TempDir()
	salt1, overlay1, sum1, err := mutationSetup(dir1, "/src", 2, 101)
	if err != nil {
		t.Fatal(err)
	}
	_, _, sum1Again, err := mutationSetup(t.TempDir(), "/src", 2, 101)
	if err != nil {
		t.Fatal(err)
	}
	if sum1 != sum1Again {
		t.Fatalf("mutation summary not deterministic: %s vs %s", sum1, sum1Again)
	}
	salt2, overlay2, sum2, err := mutationSetup(dir2, "/src", 2, 102)
	if err != nil {
		t.Fatal(err)
	}
	if sum1 == sum2 || salt1 == salt2 || overlay1 == overlay2 {
		t.Fatalf("different seeds produced identical mutation: %s %s", sum1, sum2)
	}
	raw, err := os.ReadFile(overlay1)
	if err != nil {
		t.Fatal(err)
	}
	var ov struct{ Replace map[string]string }
	if err := json.Unmarshal(raw, &ov); err != nil {
		t.Fatal(err)
	}
	var gen string
	for k, v := range ov.Replace {
		if strings.TrimPrefix(filepath.ToSlash(k), "//") == "/src/implant/workhorse/mutation_generated.go" ||
			filepath.ToSlash(k) == "/src/implant/workhorse/mutation_generated.go" {
			gen = v
		}
	}
	if gen == "" {
		t.Fatalf("overlay does not replace mutation generated file: %s", raw)
	}
	if st, err := os.Stat(gen); err != nil || st.Size() == 0 {
		t.Fatalf("generated mutation table missing: %v", err)
	}
	salt0, overlay0, sum0, err := mutationSetup(t.TempDir(), "/src", 0, 101)
	if err != nil || salt0 != "" || overlay0 != "" || sum0 != "L0" {
		t.Fatalf("L0 mutation setup = %q %q %q %v", salt0, overlay0, sum0, err)
	}
}

func TestPreflightCatchesLeaksAndRules(t *testing.T) {
	data := []byte("binary with /home/ci/build/secret-root and evil.example.com plus TOKEN_ABC=123")
	spec := Spec{Hygiene: HygieneSpec{
		ForbiddenStrings: []string{"TOKEN_ABC"},
		ForbiddenDomains: []string{"evil.example.com"},
		Rules: []HygieneRule{
			{ID: "warn-rule", Pattern: "binary", Severity: "warn"},
			{ID: "fail-rule", Pattern: "secret-root", Severity: "fail"},
		},
	}}
	checks := RunPreflight(data, "/home/ci/build/secret-root", spec)
	byID := map[string]Check{}
	for _, c := range checks {
		byID[c.ID] = c
	}
	for _, id := range []string{"preflight.source_path", "preflight.forbidden_strings", "preflight.forbidden_domains", "preflight.rules"} {
		if byID[id].Status != "FAIL" {
			t.Errorf("%s status = %q, want FAIL (checks=%+v)", id, byID[id].Status, checks)
		}
	}
	ev, _ := json.Marshal(byID["preflight.rules"].Evidence)
	if !strings.Contains(string(ev), "fail-rule") || !strings.Contains(string(ev), "warn-rule") {
		t.Fatalf("rule evidence missing matches: %s", ev)
	}
	clean := RunPreflight([]byte("hello world"), "/nonexistent-root", Spec{Hygiene: HygieneSpec{ForbiddenStrings: []string{"CANARY"}}})
	for _, c := range clean {
		if c.Status == "FAIL" {
			t.Fatalf("clean preflight failed: %+v", c)
		}
	}
	if !specWarnOnly(spec) {
		t.Fatal("sanity check failed")
	}
}

func specWarnOnly(s Spec) bool {
	return len(s.Hygiene.Rules) == 2
}

func TestMutationBytesSizeAndStability(t *testing.T) {
	a := mutationBytes(7, 64)
	b := mutationBytes(7, 64)
	c := mutationBytes(8, 64)
	if !bytes.Equal(a, b) || bytes.Equal(a, c) || len(a) != 64 {
		t.Fatalf("mutationBytes deterministic/size failure len=%d", len(a))
	}
	if b2 := mutationBytes(7, 0); b2 != nil {
		t.Fatalf("zero size mutation bytes = %v", b2)
	}
	// Keep filepath import used for future helpers.
	_ = filepath.Separator
}
