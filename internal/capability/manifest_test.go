package capability

import (
	"encoding/json"
	"strings"
	"testing"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

func TestAllBuiltinsPassLinter(t *testing.T) {
	known := knownCleanupSet()
	if !known["linux.rm"] {
		t.Fatal("linux.rm not recognized as a cleanup recipe")
	}
	for _, b := range builtins {
		if err := LintBuiltin(b, known); err != nil {
			t.Errorf("builtin %s failed linter: %v", b.ID, err)
		}
		if b.OutputNormalizer == "" && !b.BlobRoute {
			t.Errorf("builtin %s lacks output normalizer/blob route", b.ID)
		}
	}
}

const validManifest = `capability:
  id: "linux.demo.write"
  version: "1.0.0"
  intent_tags: ["file_transfer"]
  summary: "demo write primitive"
  execution:
    os: ["linux"]
    arch: ["amd64"]
    exec_unit: "native"
    implant_classes: ["workhorse"]
    min_integrity: "low"
  io_contract:
    params_schema:
      type: "object"
      required: ["path"]
      properties:
        path: {type: "string"}
    output_normalizer: "norm.linux.demo.write.v1"
    taint_output: false
  runtime_semantics:
    delivery: "AT_MOST_ONCE"
    lease_mode: "EXCLUSIVE_MUTATE"
    default_timeout_sec: 30
  opsec_profile:
    noise_tier: 3
    risk_points: 25
    behaviors:
      drops_file_to_disk: true
    edr_matrix:
      crowdstrike_falcon: "HIGH_DETECTION"
  footprint:
    mutates_state: true
    footprint_kind: "FILE"
    cleanup_recipe_id: "linux.rm"
    cleanup_param_map:
      path: "{{params.path}}"
  ai_governance:
    ai_allowed: true
    max_deception_score: 40
    requires_clean_state: true
`

func TestManifestParseLintAndRegister(t *testing.T) {
	ClearDynamic()
	t.Cleanup(ClearDynamic)
	m, err := ParseManifestYAML([]byte(validManifest))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	b, err := BuiltinFromManifest(m)
	if err != nil {
		t.Fatalf("builtin from manifest: %v", err)
	}
	if b.ID != "linux.demo.write" || b.NoiseTier != 3 || !b.MutatesState || b.CleanupRecipeID != "linux.rm" {
		t.Fatalf("unexpected builtin: %+v", b)
	}
	if b.Delivery != pb.DeliverySemantics_DELIVERY_SEMANTICS_AT_MOST_ONCE {
		t.Fatalf("delivery = %v", b.Delivery)
	}
	if b.EDRMatrix["crowdstrike_falcon"] != "HIGH_DETECTION" {
		t.Fatalf("edr matrix = %v", b.EDRMatrix)
	}
	if _, err := RegisterManifestYAML([]byte(validManifest)); err != nil {
		t.Fatalf("register: %v", err)
	}
	got, ok := Lookup("linux.demo.write")
	if !ok || got.IntentTags[0] != "file_transfer" {
		t.Fatalf("lookup dynamic = %+v, %v", got, ok)
	}
	if err := ValidateParams(got, []byte(`{}`)); err == nil {
		t.Fatal("dynamic manifest missing required path accepted")
	}
	if err := ValidateParams(got, []byte(`{"path":"/tmp/x"}`)); err != nil {
		t.Fatalf("dynamic manifest valid params rejected: %v", err)
	}
	var manifestJSON map[string]any
	if err := json.Unmarshal([]byte(ManifestJSON(got)), &manifestJSON); err != nil {
		t.Fatalf("manifest json: %v", err)
	}
	if manifestJSON["id"] != "linux.demo.write" {
		t.Fatalf("manifest json id = %v", manifestJSON["id"])
	}
	found := false
	for _, x := range List() {
		if x.ID == "linux.demo.write" {
			found = true
		}
	}
	if !found {
		t.Fatal("dynamic capability missing from List()")
	}
}

func TestLinterHardGates(t *testing.T) {
	bad := []struct {
		name string
		old  string
		new  string
	}{
		{"mutates without cleanup", `    cleanup_recipe_id: "linux.rm"`, `    cleanup_recipe_id: ""`},
		{"unknown cleanup recipe", `    cleanup_recipe_id: "linux.rm"`, `    cleanup_recipe_id: "does.not.exist"`},
		{"mutates without param map", `    cleanup_param_map:
      path: "{{params.path}}"`, `    cleanup_param_map: {}`},
		{"high noise least once", `delivery: "AT_MOST_ONCE"`, `delivery: "AT_LEAST_ONCE"`},
		{"no normalizer or blob route", `    output_normalizer: "norm.linux.demo.write.v1"`, `    output_normalizer: ""`},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			text := strings.Replace(validManifest, tc.old, tc.new, 1)
			if text == validManifest {
				t.Fatalf("replacement did not apply for %s", tc.name)
			}
			if _, err := BuiltinFromManifest(mustParseManifest(t, text)); err == nil {
				t.Fatalf("linter accepted invalid manifest: %s", tc.name)
			}
		})
	}
	// Explicit blob route satisfies the output gate.
	okManifest := strings.Replace(validManifest,
		`    output_normalizer: "norm.linux.demo.write.v1"`,
		`    output_normalizer: ""
    blob_route: true`, 1)
	if _, err := BuiltinFromManifest(mustParseManifest(t, okManifest)); err != nil {
		t.Fatalf("blob_route manifest rejected: %v", err)
	}
}

func TestLinterHighNoiseAIDisallowedGates(t *testing.T) {
	base := strings.Replace(validManifest, "ai_allowed: true", "ai_allowed: false", 1)
	if base == validManifest {
		t.Fatal("ai_allowed replacement did not apply")
	}
	if _, err := BuiltinFromManifest(mustParseManifest(t, base)); err != nil {
		t.Fatalf("AI-disallowed high-noise manifest rejected: %v", err)
	}
	bad := []struct {
		name string
		old  string
		new  string
	}{
		{"lease not exclusive", `lease_mode: "EXCLUSIVE_MUTATE"`, `lease_mode: "SHARED_READ"`},
		{"missing edr matrix", "    edr_matrix:\n      crowdstrike_falcon: \"HIGH_DETECTION\"", "    edr_matrix: {}"},
		{"missing clean state", "    requires_clean_state: true", "    requires_clean_state: false"},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			text := strings.Replace(base, tc.old, tc.new, 1)
			if text == base {
				t.Fatalf("replacement did not apply for %s", tc.name)
			}
			if _, err := BuiltinFromManifest(mustParseManifest(t, text)); err == nil {
				t.Fatalf("linter accepted invalid high-noise AI-disallowed manifest: %s", tc.name)
			}
		})
	}
}

func mustParseManifest(t *testing.T, text string) *Manifest {
	t.Helper()
	m, err := ParseManifestYAML([]byte(text))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	return m
}
