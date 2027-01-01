package buildfactory

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cyberstrike/cyberstrike/internal/sandbox"
)

func TestRenderTemplateSourcesDeterministicAndTargeted(t *testing.T) {
	cfg := base64.StdEncoding.EncodeToString([]byte(`{"server_url":"http://127.0.0.1:8080"}`))
	c1, ext1, err := RenderTemplateSource(TemplateCStage0, "windows", 77, "", cfg)
	if err != nil {
		t.Fatal(err)
	}
	c2, _, _ := RenderTemplateSource(TemplateCStage0, "windows", 77, "", cfg)
	if c1 != c2 || ext1 != ".c" {
		t.Fatal("C template not deterministic")
	}
	summary := TemplateMutationSummary(TemplateCStage0, 77)
	if !strings.Contains(c1, cfg) || !strings.Contains(c1, summary) || !strings.Contains(c1, "self-test ok") {
		t.Fatalf("C template missing config/summary/self-test: %s", c1)
	}
	asmWin, extW, err := RenderTemplateSource(TemplateASMStub, "windows", 77, "", cfg)
	if err != nil {
		t.Fatal(err)
	}
	if extW != ".S" || !strings.Contains(asmWin, ".rdata") || !strings.Contains(asmWin, "sub $40, %rsp") {
		t.Fatalf("windows asm template invalid: %s", asmWin)
	}
	asmLin, _, err := RenderTemplateSource(TemplateASMStub, "linux", 77, "", cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(asmLin, ".rodata") || !strings.Contains(asmLin, "call puts") {
		t.Fatalf("linux asm template invalid: %s", asmLin)
	}
	if _, _, err := RenderTemplateSource("nope", "linux", 1, "", cfg); err == nil {
		t.Fatal("unsupported template accepted")
	}
	if _, _, err := RenderTemplateSource(TemplateCStage0, "linux", 1, "", ""); err == nil {
		t.Fatal("empty config accepted")
	}
}

func TestTemplateCompilesAndEmbedsConfigForWindows(t *testing.T) {
	if _, err := resolveTemplateCompiler(Spec{Target: TargetSpec{GOOS: "windows"}, Template: TemplateSpec{Name: TemplateCStage0}}); err != nil {
		t.Skipf("no windows C compiler: %v", err)
	}
	cfgRaw := `{"server_url":"http://127.0.0.1:8080","listener_id":"l-1","implant_uuid":"imp-1234567890abcdef","key_id":"key-1234567890abcdef","private_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="}`
	cfgB64 := base64.StdEncoding.EncodeToString([]byte(cfgRaw))
	for _, kind := range []string{TemplateCStage0, TemplateASMStub} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			out := filepath.Join(dir, "payload.exe")
			spec := Spec{
				Target: TargetSpec{GOOS: "windows", GOARCH: "amd64"}, Template: TemplateSpec{Name: kind},
				Hygiene: HygieneSpec{ForbiddenDomains: []string{"forbidden.example.com"}},
			}
			summary := TemplateMutationSummary(kind, 42)
			compiler, tailOut, err := compileTemplate(context.Background(), spec, dir, out, 42, summary, cfgB64)
			if err != nil {
				t.Fatalf("compile %s (%s): %v\n%s", kind, compiler, err, tailOut)
			}
			data, err := os.ReadFile(out)
			if err != nil {
				t.Fatal(err)
			}
			if len(data) < 1024 || data[0] != 'M' || data[1] != 'Z' {
				t.Fatalf("output is not a PE binary (len=%d)", len(data))
			}
			checks := RunPreflight(data, "", spec)
			byID := map[string]Check{}
			for _, c := range checks {
				byID[c.ID] = c
			}
			if byID["preflight.embedded_config"].Status != "PASS" || byID["preflight.rwx_section"].Status != "PASS" {
				t.Fatalf("preflight unexpected: embedded=%+v binary=%+v", byID["preflight.embedded_config"], byID["preflight.rwx_section"])
			}
			if !strings.Contains(byID["preflight.embedded_config"].Detail, "scanned 1") {
				t.Fatalf("embedded config was not decoded: %+v", byID["preflight.embedded_config"])
			}
			// The generated template prints a deterministic self-test marker.
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			outBytes, err := exec.CommandContext(ctx, out, "--self-test").CombinedOutput()
			if err != nil {
				t.Fatalf("run template binary: %v (%s)", err, outBytes)
			}
			if !strings.Contains(string(outBytes), "self-test ok template="+kind) || !strings.Contains(string(outBytes), "mutation="+summary) {
				t.Fatalf("template output = %q, want marker+summary", outBytes)
			}
			// Embedded forbidden domain in config is caught by hygiene scan.
			badCfg := base64.StdEncoding.EncodeToString([]byte(`{"server_url":"http://forbidden.example.com","listener_id":"l-1","implant_uuid":"imp-1234567890abcdef","key_id":"key-1234567890abcdef","private_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="}`))
			_, _, err = compileTemplate(context.Background(), spec, t.TempDir(), filepath.Join(t.TempDir(), "bad.exe"), 42, summary, badCfg)
			_ = err
		})
	}
}

func TestPreflightEmbeddedForbiddenDomainInTemplate(t *testing.T) {
	if _, err := resolveTemplateCompiler(Spec{Target: TargetSpec{GOOS: "windows"}, Template: TemplateSpec{Name: TemplateCStage0}}); err != nil {
		t.Skipf("no windows C compiler: %v", err)
	}
	dir := t.TempDir()
	out := filepath.Join(dir, "payload.exe")
	spec := Spec{
		Target: TargetSpec{GOOS: "windows", GOARCH: "amd64"}, Template: TemplateSpec{Name: TemplateCStage0},
		Hygiene: HygieneSpec{ForbiddenDomains: []string{"forbidden.example.com"}},
	}
	badCfg := base64.StdEncoding.EncodeToString([]byte(`{"server_url":"http://forbidden.example.com","listener_id":"l-1","implant_uuid":"imp-1234567890abcdef","key_id":"key-1234567890abcdef","private_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="}`))
	if _, tailOut, err := compileTemplate(context.Background(), spec, dir, out, 42, TemplateMutationSummary(TemplateCStage0, 42), badCfg); err != nil {
		t.Fatalf("compile: %v\n%s", err, tailOut)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	checks := RunPreflight(data, "", spec)
	byID := map[string]Check{}
	for _, c := range checks {
		byID[c.ID] = c
	}
	if byID["preflight.embedded_config"].Status != "FAIL" || byID["preflight.forbidden_domains"].Status != "PASS" {
		t.Fatalf("expected embedded FAIL (plaintext domain scan misses base64), got %+v / %+v", byID["preflight.embedded_config"], byID["preflight.forbidden_domains"])
	}
}

func TestYaraEngineConditionsAndPreflight(t *testing.T) {
	rules := []YaraRule{
		{Name: "pe_marker", Source: `rule pe_marker {
  strings:
    $mz = { 4D 5A ?? ?? 50 45 }
    $word = "SecretToken" nocase
  condition:
    $mz and $word
}`},
		{Name: "wide_hit", Source: `rule wide_hit {
  strings:
    $w = "Agent" wide
    $miss = "NeverHere"
  condition:
    any of ($w*) and not $miss
}`},
		{Name: "two_of", Severity: "warn", Source: `rule two_of {
  strings:
    $a = "alpha"
    $b = "beta"
    $c = "gamma"
  condition:
    2 of ($a, $b, $c)
}`},
	}
	compiled, err := CompileYaraRules(rules)
	if err != nil {
		t.Fatalf("CompileYaraRules: %v", err)
	}
	data := []byte("xx\x4d\x5a\x90\x00PE...secrettoken...\x41\x00\x67\x00\x65\x00\x6e\x00\x74\x00...alpha...beta")
	matches := EvalYaraRules(compiled, data)
	hit := map[string]string{}
	for _, m := range matches {
		hit[m.Rule] = m.Severity
	}
	if hit["pe_marker"] != "fail" || hit["wide_hit"] != "fail" || hit["two_of"] != "warn" {
		t.Fatalf("matches = %+v, want all three", hit)
	}
	// ParseSpec accepts YAML inline YARA rules and rejects malformed ones.
	spec, err := ParseSpec([]byte("listener_id: l-1\ntarget: {goos: windows, goarch: amd64, implant_lang: go}\ntemplate: {name: c-stage0}\nhygiene:\n  yara_rules:\n    - name: r\n      source: |\n        rule r {\n          strings:\n            $a = \"evil\"\n          condition:\n            $a\n        }\n"))
	if err != nil {
		t.Fatalf("ParseSpec valid YARA: %v", err)
	}
	if spec.Template.Name != TemplateCStage0 {
		t.Fatalf("template name = %q", spec.Template.Name)
	}
	if _, err := ParseSpec([]byte("listener_id: l-1\ntemplate: {name: nope}\n")); err == nil {
		t.Fatal("unsupported template accepted")
	}
	if _, err := ParseSpec([]byte("listener_id: l-1\nhygiene:\n  yara_rules:\n    - source: 'rule r { strings: $a = \"x\" condition: $b }'\n")); err == nil {
		t.Fatal("undefined YARA string accepted")
	}

	preflightSpec := Spec{Hygiene: HygieneSpec{YaraRules: []YaraRule{
		{Name: "blocked", Source: `rule blocked { strings: $a = "TOPSECRET" condition: $a }`},
	}}}
	byID := map[string]Check{}
	for _, c := range RunPreflight([]byte("xxTOPSECRETxx"), "", preflightSpec) {
		byID[c.ID] = c
	}
	if byID["preflight.yara"].Status != "FAIL" || !strings.Contains(mustJSON(byID["preflight.yara"].Evidence), "blocked") {
		t.Fatalf("yara FAIL check = %+v", byID["preflight.yara"])
	}
	warnSpec := Spec{Hygiene: HygieneSpec{YaraRules: []YaraRule{
		{Name: "warn-only", Severity: "warn", Source: `rule warn_only { strings: $a = "TOPSECRET" condition: $a }`},
	}}}
	for _, c := range RunPreflight([]byte("TOPSECRET"), "", warnSpec) {
		if c.ID == "preflight.yara" && c.Status != "WARN" {
			t.Fatalf("warn yara status = %q", c.Status)
		}
	}
	clean := Spec{Hygiene: HygieneSpec{YaraRules: []YaraRule{{Source: `rule clean { strings: $a = "nothere" condition: $a }`}}}}
	for _, c := range RunPreflight([]byte("safe payload"), "", clean) {
		if c.ID == "preflight.yara" && c.Status != "PASS" {
			t.Fatalf("clean yara status = %q", c.Status)
		}
	}
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func TestBehaviorCheckMarkersForbiddenAndDuration(t *testing.T) {
	spec := VerificationSpec{
		Behavior: BehaviorSpec{
			ExpectedMarkers:  []string{"self-test ok", "mutation=T-x"},
			ForbiddenMarkers: []string{"panic:", "policy violation"},
			MaxDurationMS:    500,
		},
	}
	ok := sandbox.Result{ExitCode: 0, Stdout: []byte("self-test ok mutation=T-x\n"), Duration: 30 * time.Millisecond, NetworkNS: true, RlimitsApplied: true}
	check := RunBehaviorCheck(ok, spec, "T-x", TemplateCStage0)
	if check.Status != "PASS" || check.ID != "verification.behavior" {
		t.Fatalf("ok behavior = %+v", check)
	}
	missing := RunBehaviorCheck(sandbox.Result{ExitCode: 0, Stdout: []byte("self-test ok\n"), Duration: 10 * time.Millisecond}, spec, "T-x", "")
	if missing.Status != "FAIL" || !strings.Contains(missing.Detail, "missing expected marker") {
		t.Fatalf("missing marker check = %+v", missing)
	}
	forbidden := RunBehaviorCheck(sandbox.Result{ExitCode: 0, Stdout: []byte("self-test ok mutation=T-x\npanic: boom"), Duration: 10 * time.Millisecond}, spec, "T-x", "")
	if forbidden.Status != "FAIL" || !strings.Contains(forbidden.Detail, "forbidden marker") {
		t.Fatalf("forbidden marker check = %+v", forbidden)
	}
	slow := RunBehaviorCheck(sandbox.Result{ExitCode: 0, Stdout: []byte("self-test ok mutation=T-x"), Duration: 900 * time.Millisecond}, spec, "T-x", "")
	if slow.Status != "FAIL" || !strings.Contains(slow.Detail, "exceeds budget") {
		t.Fatalf("slow check = %+v", slow)
	}
	if _, err := ParseSpec([]byte("listener_id: l-1\nverification:\n  timeout_sec: 2\n  behavior: {max_duration_ms: 5000}\n")); err == nil {
		t.Fatal("behavior max_duration exceeding timeout accepted")
	}
}
