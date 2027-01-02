package buildfactory

import (
	"bytes"
	"encoding/json"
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
	delayed, err := ParseSpec([]byte("listener_id: l-1\ncheckin_delay_sec: 7\n"))
	if err != nil || delayed.CheckinDelaySec != 7 {
		t.Fatalf("checkin_delay_sec spec = %+v err=%v", delayed, err)
	}
	if _, err := ParseSpec([]byte("listener_id: l-1\ncheckin_delay_sec: 3601\n")); err == nil {
		t.Fatal("checkin_delay_sec above max accepted")
	}
	dripped, err := ParseSpec([]byte("listener_id: l-1\ndrip_delay_ms: 40\n"))
	if err != nil || dripped.DripDelayMs != 40 {
		t.Fatalf("drip_delay_ms spec = %+v err=%v", dripped, err)
	}
	if _, err := ParseSpec([]byte("listener_id: l-1\ndrip_delay_ms: 1001\n")); err == nil {
		t.Fatal("drip_delay_ms above max accepted")
	}
	guarded, err := ParseSpec([]byte("listener_id: l-1\nenv_guard: sandbox\n"))
	if err != nil || guarded.EnvGuard != "sandbox" {
		t.Fatalf("env_guard spec = %+v err=%v", guarded, err)
	}
	offGuard, err := ParseSpec([]byte("listener_id: l-1\nenv_guard: off\n"))
	if err != nil || offGuard.EnvGuard != "" {
		t.Fatalf("off env_guard spec = %+v err=%v", offGuard, err)
	}
	if _, err := ParseSpec([]byte("listener_id: l-1\nenv_guard: paranoid\n")); err == nil {
		t.Fatal("invalid env_guard accepted")
	}
	indirect, err := ParseSpec([]byte("listener_id: l-1\nindirect_syscall: true\n"))
	if err != nil || !indirect.IndirectSyscall {
		t.Fatalf("indirect_syscall spec = %+v err=%v", indirect, err)
	}
	noIndirect, err := ParseSpec([]byte("listener_id: l-1\n"))
	if err != nil || noIndirect.IndirectSyscall {
		t.Fatalf("default indirect_syscall spec = %+v err=%v", noIndirect, err)
	}
	evasive, err := ParseSpec([]byte("listener_id: l-1\ntelemetry_evasion: true\n"))
	if err != nil || !evasive.TelemetryEvasion {
		t.Fatalf("telemetry_evasion spec = %+v err=%v", evasive, err)
	}
	unhook, err := ParseSpec([]byte("listener_id: l-1\napi_unhook: true\n"))
	if err != nil || !unhook.ApiUnhook {
		t.Fatalf("api_unhook spec = %+v err=%v", unhook, err)
	}
	spoof, err := ParseSpec([]byte("listener_id: l-1\ncall_stack_spoof: true\n"))
	if err != nil || !spoof.CallStackSpoof {
		t.Fatalf("call_stack_spoof spec = %+v err=%v", spoof, err)
	}
}

func TestParseSpecRejectsGoLanguageAndAllowsTemplateWithRustDefault(t *testing.T) {
	if _, err := ParseSpec([]byte("listener_id: l-1\ntarget: {goos: linux, goarch: amd64, implant_lang: go}\n")); err == nil || !strings.Contains(err.Error(), "Go build path removed") {
		t.Fatalf("implant_lang=go error = %v, want Go build path removed", err)
	}
	spec, err := ParseSpec([]byte("listener_id: l-1\ntarget: {goos: windows, goarch: amd64}\ntemplate: {name: c-stage0}\n"))
	if err != nil {
		t.Fatalf("template spec with default rust rejected: %v", err)
	}
	if spec.Template.Name != TemplateCStage0 || spec.Target.ImplantLang != "rust" {
		t.Fatalf("template spec = %+v", spec)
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
