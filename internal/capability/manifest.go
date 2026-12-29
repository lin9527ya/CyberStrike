package capability

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"

	"google.golang.org/protobuf/encoding/protojson"
	"gopkg.in/yaml.v3"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

// Manifest is the declarative capability contract (YAML) described in the M4
// design. It is converted into Builtin for the registry and into
// pb.Capability for RPC clients.
type Manifest struct {
	Capability ManifestBody `yaml:"capability" json:"capability"`
}

type ManifestBody struct {
	ID           string               `yaml:"id" json:"id"`
	Version      string               `yaml:"version" json:"version"`
	IntentTags   []string             `yaml:"intent_tags" json:"intent_tags"`
	Summary      string               `yaml:"summary" json:"summary"`
	Execution    ManifestExecution    `yaml:"execution" json:"execution"`
	IOContract   ManifestIO           `yaml:"io_contract" json:"io_contract"`
	Runtime      ManifestRuntime      `yaml:"runtime_semantics" json:"runtime_semantics"`
	Opsec        ManifestOpsec        `yaml:"opsec_profile" json:"opsec_profile"`
	Footprint    ManifestFootprint    `yaml:"footprint" json:"footprint"`
	AIGovernance ManifestAIGovernance `yaml:"ai_governance" json:"ai_governance"`
}

type ManifestExecution struct {
	OS                 []string `yaml:"os" json:"os"`
	Arch               []string `yaml:"arch" json:"arch"`
	ExecUnit           string   `yaml:"exec_unit" json:"exec_unit"`
	ImplantClasses     []string `yaml:"implant_classes" json:"implant_classes"`
	MinIntegrity       string   `yaml:"min_integrity" json:"min_integrity"`
	RequiredPrivileges []string `yaml:"required_privileges" json:"required_privileges"`
	ArtifactSHA256     string   `yaml:"artifact_sha256" json:"artifact_sha256"`
	ExtraDLLImports    []string `yaml:"extra_dll_imports" json:"extra_dll_imports"`
}

type ManifestIO struct {
	ParamsSchema     map[string]any `yaml:"params_schema" json:"params_schema"`
	OutputNormalizer string         `yaml:"output_normalizer" json:"output_normalizer"`
	TaintOutput      bool           `yaml:"taint_output" json:"taint_output"`
	BlobRoute        bool           `yaml:"blob_route" json:"blob_route"`
}

type ManifestRuntime struct {
	Delivery          string   `yaml:"delivery" json:"delivery"`
	LeaseMode         string   `yaml:"lease_mode" json:"lease_mode"`
	TargetLocks       []string `yaml:"target_locks" json:"target_locks"`
	DefaultTimeoutSec uint32   `yaml:"default_timeout_sec" json:"default_timeout_sec"`
}

type ManifestOpsec struct {
	NoiseTier  uint32            `yaml:"noise_tier" json:"noise_tier"`
	RiskPoints uint32            `yaml:"risk_points" json:"risk_points"`
	Behaviors  map[string]bool   `yaml:"behaviors" json:"behaviors"`
	EDRMatrix  map[string]string `yaml:"edr_matrix" json:"edr_matrix"`
}

type ManifestFootprint struct {
	MutatesState    bool              `yaml:"mutates_state" json:"mutates_state"`
	FootprintKind   string            `yaml:"footprint_kind" json:"footprint_kind"`
	CleanupRecipeID string            `yaml:"cleanup_recipe_id" json:"cleanup_recipe_id"`
	CleanupParamMap map[string]string `yaml:"cleanup_param_map" json:"cleanup_param_map"`
}

type ManifestAIGovernance struct {
	AIAllowed          bool   `yaml:"ai_allowed" json:"ai_allowed"`
	MaxDeceptionScore  uint32 `yaml:"max_deception_score" json:"max_deception_score"`
	RequiresCleanState bool   `yaml:"requires_clean_state" json:"requires_clean_state"`
}

// ParseManifestYAML accepts both the documented {"capability": {...}} wrapper
// and a bare capability body.
func ParseManifestYAML(data []byte) (*Manifest, error) {
	var raw map[string]any
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("capability: parse YAML: %w", err)
	}
	var m Manifest
	if _, wrapped := raw["capability"]; wrapped {
		if err := yaml.Unmarshal(data, &m); err != nil {
			return nil, fmt.Errorf("capability: parse manifest: %w", err)
		}
	} else {
		if err := yaml.Unmarshal(data, &m.Capability); err != nil {
			return nil, fmt.Errorf("capability: parse manifest: %w", err)
		}
	}
	if m.Capability.ParamsSchema() == nil {
		m.Capability.IOContract.ParamsSchema = map[string]any{"type": "object"}
	}
	return &m, nil
}

// ParamsSchema is a helper on ManifestBody.
func (b ManifestBody) ParamsSchema() map[string]any { return b.IOContract.ParamsSchema }

// BuiltinFromManifest converts and validates a declarative manifest.
func BuiltinFromManifest(m *Manifest) (Builtin, error) {
	if m == nil {
		return Builtin{}, errors.New("capability: nil manifest")
	}
	body := m.Capability
	paramsJSON, err := json.Marshal(body.IOContract.ParamsSchema)
	if err != nil {
		return Builtin{}, fmt.Errorf("capability: params_schema: %w", err)
	}
	delivery, ok := deliveryFromString(body.Runtime.Delivery)
	if !ok {
		return Builtin{}, fmt.Errorf("capability: %s: invalid runtime_semantics.delivery %q", body.ID, body.Runtime.Delivery)
	}
	leaseMode, ok := leaseModeFromString(body.Runtime.LeaseMode)
	if !ok {
		return Builtin{}, fmt.Errorf("capability: %s: invalid runtime_semantics.lease_mode %q", body.ID, body.Runtime.LeaseMode)
	}
	if body.Opsec.NoiseTier > 4 {
		return Builtin{}, fmt.Errorf("capability: %s: noise_tier %d outside 0..4", body.ID, body.Opsec.NoiseTier)
	}
	risk := body.Opsec.RiskPoints
	if risk == 0 && body.Opsec.NoiseTier > 0 {
		risk = body.Opsec.NoiseTier * 10
	}
	var required []string
	if rawReq, ok := body.IOContract.ParamsSchema["required"]; ok {
		switch list := rawReq.(type) {
		case []any:
			for _, v := range list {
				if s, ok := v.(string); ok {
					required = append(required, s)
				}
			}
		case []string:
			required = append(required, list...)
		}
	}
	edr := map[string]string{}
	for k, v := range body.Opsec.EDRMatrix {
		rating := strings.ToUpper(strings.TrimSpace(v))
		if _, ok := edrRatingFromString(rating); !ok {
			return Builtin{}, fmt.Errorf("capability: %s: invalid edr_matrix rating %q for %s", body.ID, v, k)
		}
		edr[k] = rating
	}
	execUnit, err := execUnitFromString(body.Execution.ExecUnit)
	if err != nil {
		return Builtin{}, err
	}
	minIntegrity, err := integrityFromString(body.Execution.MinIntegrity)
	if err != nil {
		return Builtin{}, err
	}
	var classes []pb.ImplantClass
	for _, raw := range body.Execution.ImplantClasses {
		switch strings.ToLower(strings.TrimSpace(raw)) {
		case "ghost":
			classes = append(classes, pb.ImplantClass_IMPLANT_CLASS_GHOST)
		case "workhorse":
			classes = append(classes, pb.ImplantClass_IMPLANT_CLASS_WORKHORSE)
		default:
			return Builtin{}, fmt.Errorf("capability: %s: invalid implant class %q", body.ID, raw)
		}
	}
	b := Builtin{
		ID: body.ID, Version: body.Version, Summary: body.Summary,
		ParamsSchemaJSON: string(paramsJSON), RequiredParams: required,
		NoiseTier: body.Opsec.NoiseTier, RiskPoints: risk,
		Delivery: delivery, LeaseMode: leaseMode,
		IntentTags:   body.IntentTags,
		MutatesState: body.Footprint.MutatesState, FootprintKind: body.Footprint.FootprintKind,
		CleanupRecipeID: body.Footprint.CleanupRecipeID, CleanupParamMap: body.Footprint.CleanupParamMap,
		OutputNormalizer: body.IOContract.OutputNormalizer, TaintOutput: body.IOContract.TaintOutput,
		BlobRoute: body.IOContract.BlobRoute,
		AIAllowed: body.AIGovernance.AIAllowed, MaxDeceptionScore: body.AIGovernance.MaxDeceptionScore,
		RequiresCleanState: body.AIGovernance.RequiresCleanState,
		EDRMatrix:          edr, Behaviors: body.Opsec.Behaviors,
		ExecUnit: execUnit, OS: body.Execution.OS, Arch: body.Execution.Arch,
		ImplantClasses: classes, MinIntegrity: minIntegrity,
		RequiredPrivileges: body.Execution.RequiredPrivileges, ArtifactSHA256: body.Execution.ArtifactSHA256,
		ExtraDLLImports:    body.Execution.ExtraDLLImports,
		RuntimeTargetLocks: body.Runtime.TargetLocks, DefaultTimeoutSec: body.Runtime.DefaultTimeoutSec,
	}
	if err := LintBuiltin(b, knownCleanupSet()); err != nil {
		return Builtin{}, err
	}
	return b, nil
}

func knownCleanupSet() map[string]bool {
	regMu.RLock()
	defer regMu.RUnlock()
	set := map[string]bool{}
	for _, b := range builtins {
		if b.FootprintKind == "CLEANUP" || b.CleanupRecipeID == b.ID && b.CleanupRecipeID != "" {
			set[b.ID] = true
		}
	}
	for id, b := range dynamic {
		set[id] = b.FootprintKind == "CLEANUP" || (b.CleanupRecipeID == b.ID && b.CleanupRecipeID != "")
	}
	return set
}

// LintBuiltin enforces the three hard capability contract gates:
//  1. state-mutating capabilities must bind an existing cleanup recipe and map
//  2. state-mutating or noise-tier >= 3 capabilities must be AT_MOST_ONCE
//  3. output must have a normalizer or explicit Blob route
func LintBuiltin(b Builtin, cleanupRecipes map[string]bool) error {
	var problems []string
	if strings.TrimSpace(b.ID) == "" {
		problems = append(problems, "id is required")
	}
	if strings.TrimSpace(b.Version) == "" {
		problems = append(problems, "version is required")
	}
	var schema map[string]any
	if err := json.Unmarshal([]byte(b.ParamsSchemaJSON), &schema); err != nil {
		problems = append(problems, "params_schema is not valid JSON")
	}
	if b.NoiseTier > 4 {
		problems = append(problems, fmt.Sprintf("noise_tier %d outside 0..4", b.NoiseTier))
	}
	if b.MutatesState {
		if strings.TrimSpace(b.CleanupRecipeID) == "" {
			problems = append(problems, "mutates_state requires cleanup_recipe_id")
		} else if !cleanupRecipes[b.CleanupRecipeID] && !(b.CleanupRecipeID == b.ID && b.FootprintKind == "CLEANUP") {
			problems = append(problems, fmt.Sprintf("cleanup_recipe_id %q does not reference a known cleanup capability", b.CleanupRecipeID))
		}
		if len(b.CleanupParamMap) == 0 {
			problems = append(problems, "mutates_state requires cleanup_param_map")
		}
		for k, v := range b.CleanupParamMap {
			if strings.TrimSpace(k) == "" || strings.TrimSpace(v) == "" {
				problems = append(problems, "cleanup_param_map has empty key or value")
			}
		}
	}
	if (b.MutatesState || b.NoiseTier >= 3) && b.Delivery != pb.DeliverySemantics_DELIVERY_SEMANTICS_AT_MOST_ONCE {
		problems = append(problems, "mutating or noise_tier >= 3 capability must use AT_MOST_ONCE")
	}
	if strings.TrimSpace(b.OutputNormalizer) == "" && !b.BlobRoute {
		problems = append(problems, "io_contract requires output_normalizer or blob_route=true")
	}
	if b.NoiseTier >= 3 && !b.AIAllowed {
		if b.LeaseMode != pb.LeaseMode_LEASE_MODE_EXCLUSIVE_MUTATE {
			problems = append(problems, "high-noise AI-disallowed capability must use EXCLUSIVE_MUTATE")
		}
		if len(b.EDRMatrix) == 0 {
			problems = append(problems, "high-noise AI-disallowed capability requires edr_matrix")
		}
		if !b.RequiresCleanState {
			problems = append(problems, "high-noise AI-disallowed capability requires requires_clean_state")
		}
	}
	if len(problems) > 0 {
		return fmt.Errorf("capability linter rejected %q: %s", b.ID, strings.Join(problems, "; "))
	}
	return nil
}

var (
	regMu   sync.RWMutex
	dynamic = map[string]Builtin{}
)

// RegisterManifestYAML parses, lints and registers a manifest in the runtime
// registry. Empty version replaces an existing dynamic capability id.
func RegisterManifestYAML(data []byte) (Builtin, error) {
	m, err := ParseManifestYAML(data)
	if err != nil {
		return Builtin{}, err
	}
	b, err := BuiltinFromManifest(m)
	if err != nil {
		return Builtin{}, err
	}
	regMu.Lock()
	dynamic[b.ID] = b
	regMu.Unlock()
	return b, nil
}

// ClearDynamic removes all dynamically registered manifests (used by tests).
func ClearDynamic() {
	regMu.Lock()
	dynamic = map[string]Builtin{}
	regMu.Unlock()
}

func deliveryFromString(s string) (pb.DeliverySemantics, bool) {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "AT_LEAST_ONCE":
		return pb.DeliverySemantics_DELIVERY_SEMANTICS_AT_LEAST_ONCE, true
	case "AT_MOST_ONCE":
		return pb.DeliverySemantics_DELIVERY_SEMANTICS_AT_MOST_ONCE, true
	default:
		return pb.DeliverySemantics_DELIVERY_SEMANTICS_UNSPECIFIED, false
	}
}

func leaseModeFromString(s string) (pb.LeaseMode, bool) {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "SHARED_READ":
		return pb.LeaseMode_LEASE_MODE_SHARED_READ, true
	case "EXCLUSIVE_MUTATE":
		return pb.LeaseMode_LEASE_MODE_EXCLUSIVE_MUTATE, true
	default:
		return pb.LeaseMode_LEASE_MODE_UNSPECIFIED, false
	}
}

func execUnitFromString(s string) (pb.ExecUnit, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "native":
		return pb.ExecUnit_EXEC_UNIT_NATIVE, nil
	case "bytecode_vm":
		return pb.ExecUnit_EXEC_UNIT_BYTECODE_VM, nil
	case "coff_bof":
		return pb.ExecUnit_EXEC_UNIT_COFF_BOF, nil
	case "bof_pe":
		return pb.ExecUnit_EXEC_UNIT_BOF_PE, nil
	case "cloud_api":
		return pb.ExecUnit_EXEC_UNIT_CLOUD_API, nil
	default:
		return 0, fmt.Errorf("capability: invalid exec_unit %q", s)
	}
}

func integrityFromString(s string) (pb.IntegrityLevel, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "low":
		return pb.IntegrityLevel_INTEGRITY_LEVEL_LOW, nil
	case "medium":
		return pb.IntegrityLevel_INTEGRITY_LEVEL_MEDIUM, nil
	case "high":
		return pb.IntegrityLevel_INTEGRITY_LEVEL_HIGH, nil
	case "system":
		return pb.IntegrityLevel_INTEGRITY_LEVEL_SYSTEM, nil
	default:
		return 0, fmt.Errorf("capability: invalid min_integrity %q", s)
	}
}

func edrRatingFromString(s string) (pb.EdrRating, bool) {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "EVADED_VERIFIED":
		return pb.EdrRating_EDR_RATING_EVADED_VERIFIED, true
	case "MEDIUM_ALERT":
		return pb.EdrRating_EDR_RATING_MEDIUM_ALERT, true
	case "HIGH_DETECTION":
		return pb.EdrRating_EDR_RATING_HIGH_DETECTION, true
	case "UNKNOWN", "":
		return pb.EdrRating_EDR_RATING_UNKNOWN, true
	default:
		return pb.EdrRating_EDR_RATING_UNSPECIFIED, false
	}
}

func pbNoiseTier(n uint32) pb.NoiseTier {
	// Numeric 0..4 maps to NOISE_TIER_L0..L4 (enum 1..5).
	if n > 4 {
		n = 4
	}
	return pb.NoiseTier(n + 1)
}

// ManifestPB builds the protobuf capability descriptor from the registry row.
func ManifestPB(b Builtin) *pb.Capability {
	edr := map[string]pb.EdrRating{}
	for k, v := range b.EDRMatrix {
		if r, ok := edrRatingFromString(v); ok {
			edr[k] = r
		}
	}
	return &pb.Capability{
		Id: b.ID, Version: b.Version, IntentTags: append([]string(nil), b.IntentTags...), Summary: b.Summary,
		Execution: &pb.ExecutionSpec{
			Os: append([]string(nil), b.OS...), Arch: append([]string(nil), b.Arch...),
			ExecUnit: b.ExecUnit, ImplantClasses: append([]pb.ImplantClass(nil), b.ImplantClasses...),
			MinIntegrity: b.MinIntegrity, RequiredPrivileges: append([]string(nil), b.RequiredPrivileges...),
			ArtifactSha256: b.ArtifactSHA256, ExtraDllImports: append([]string(nil), b.ExtraDLLImports...),
		},
		IoContract: &pb.IoContract{
			ParamsSchemaJson: b.ParamsSchemaJSON, OutputNormalizer: b.OutputNormalizer,
			TaintOutput: b.TaintOutput, BlobRoute: b.BlobRoute,
		},
		RuntimeSemantics: &pb.RuntimeSemantics{
			Delivery: b.Delivery, LeaseMode: b.LeaseMode,
			TargetLocks: append([]string(nil), b.RuntimeTargetLocks...), DefaultTimeoutSec: b.DefaultTimeoutSec,
		},
		OpsecProfile: &pb.OpsecProfile{
			NoiseTier: pbNoiseTier(b.NoiseTier), RiskPoints: b.RiskPoints,
			Behaviors: &pb.OpsecBehaviors{
				SpawnsChildProcess:          b.Behaviors["spawns_child_process"],
				DropsFileToDisk:             b.Behaviors["drops_file_to_disk"],
				TouchesLsass:                b.Behaviors["touches_lsass"],
				ModifiesRemoteRegistryOrScm: b.Behaviors["modifies_remote_registry_or_scm"],
				RequiresInteractiveBoost:    b.Behaviors["requires_interactive_boost"],
			},
			EdrMatrix: edr,
		},
		Footprint: &pb.FootprintContract{
			MutatesState: b.MutatesState, FootprintKind: b.FootprintKind,
			CleanupRecipeId: b.CleanupRecipeID, CleanupParamMap: copyStringMap(b.CleanupParamMap),
		},
		AiGovernance: &pb.AiGovernance{
			AiAllowed: b.AIAllowed, MaxDeceptionScore: b.MaxDeceptionScore,
			RequiresCleanState: b.RequiresCleanState,
		},
	}
}

func copyStringMap(in map[string]string) map[string]string {
	if in == nil {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

// ManifestJSON returns the protojson representation used by RPC/Web clients.
func ManifestJSON(b Builtin) string {
	raw, err := protojson.Marshal(ManifestPB(b))
	if err != nil {
		return "{}"
	}
	return string(raw)
}

func sortedDynamic() []Builtin {
	regMu.RLock()
	defer regMu.RUnlock()
	ids := make([]string, 0, len(dynamic))
	for id := range dynamic {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := make([]Builtin, 0, len(ids))
	for _, id := range ids {
		out = append(out, dynamic[id])
	}
	return out
}
