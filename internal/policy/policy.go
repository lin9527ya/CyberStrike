// Package policy implements the deterministic five-stage policy pipeline:
// contract checks (host layer), RoE hard guardrails, target deception gates,
// velocity guard and CEL OPSEC rules. RoE hard denials can never be bypassed
// by human --force; --force only downgrades OPSEC verdicts.
package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"

	cel "cel.dev/cel-go/cel"
	"gopkg.in/yaml.v3"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

// Action and track strings used by policy bundle YAML.
const (
	ActionAllow              = "ALLOW"
	ActionAllowWithWarning   = "ALLOW_WITH_WARNING"
	ActionRequireHITL        = "REQUIRE_HITL"
	ActionDenyWithAlterative = "DENY_WITH_ALTERNATIVE"
	ActionHardDeny           = "HARD_DENY"

	TrackROE      = "ROE"
	TrackOPSEC    = "OPSEC"
	TrackContract = "CONTRACT"
)

// Bundle is the declarative policy document (CEL expressions only).
type Bundle struct {
	Version  string   `yaml:"version"`
	Settings Settings `yaml:"settings"`
	Rules    []Rule   `yaml:"rules"`
}

type Settings struct {
	RoeVersion             string `yaml:"roe_version"`
	AllowDisruptiveActions bool   `yaml:"allow_disruptive_actions"`
}

type Rule struct {
	ID       string `yaml:"id"`
	Track    string `yaml:"track"`
	Priority int    `yaml:"priority"`
	Action   string `yaml:"action"`
	When     string `yaml:"when"`
	Reason   string `yaml:"reason"`
}

// Input is the read-only evaluation context computed by the host. CEL sees it
// as nested maps with snake_case keys matching the policy bundle examples.
type Input struct {
	Actor      ActorInput      `json:"actor"`
	Capability CapabilityInput `json:"capability"`
	Target     TargetInput     `json:"target"`
	Session    SessionInput    `json:"session"`
	Roe        RoeInput        `json:"roe"`
	Envelope   EnvelopeInput   `json:"envelope"`
	Velocity   VelocityInput   `json:"velocity"`
	Task       TaskInput       `json:"task"`
}

type ActorInput struct {
	ID       string
	Kind     string // HUMAN | AI_AGENT | SERVICE
	Priority uint32
	IsAI     bool
	IsHuman  bool
	Force    bool
}

type CapabilityInput struct {
	ID                 string
	Version            string
	IntentTags         []string
	NoiseTier          uint32
	RiskPoints         uint32
	MutatesState       bool
	AIAllowed          bool
	MaxDeceptionScore  uint32
	RequiresCleanState bool
	OutputNormalizer   string
	BlobRoute          bool
	Delivery           string
	LeaseMode          string
	EDRMatrix          map[string]string
	Behaviors          map[string]bool
	ExecUnit           string
	OS                 []string
	Arch               []string
	ExtraDLLImports    []string
	CleanupRecipeID    string
	FootprintKind      string
}

type SecurityControl struct {
	Product string
	Rating  string
}

type TargetInput struct {
	EntityID           string
	Epoch              uint64
	RoeScope           string
	DeceptionScore     uint32
	StateDirty         bool
	EDRFingerprintHash string
	SecurityControls   []SecurityControl
}

type SessionInput struct {
	ID              string
	VRFID           string
	IPs             []string
	SleepSec        uint32
	HostProcessTier string
	LoadedModules   []string
}

type RoeInput struct {
	ScopeValid             bool
	AllowedCIDRs           []string
	AllowDisruptiveActions bool
	RoeVersion             string
}

type EnvelopeInput struct {
	Provided      bool
	Valid         bool
	Covers        bool
	ID            string
	Reason        string
	PolicyVersion string
	RoeVersion    string
	RemainingRisk uint32
	MaxNoiseTier  uint32
}

type VelocityInput struct {
	HighNoiseCount  uint32
	TargetTaskCount uint32
	WindowMinutes   uint32
}

type TaskInput struct {
	TargetEntityID string
	CapabilityID   string
}

type compiledRule struct {
	spec   Rule
	prg    cel.Program
	action pb.PolicyVerdictKind
	track  pb.PolicyTrack
}

// Engine is an immutable compiled policy bundle.
type Engine struct {
	bundle  Bundle
	hash    string
	version string // version + short hash
	roeVer  string
	rules   []compiledRule
	env     *cel.Env
}

// Holder allows atomic hot reload of the active policy engine.
type Holder struct {
	mu sync.RWMutex
	e  *Engine
}

func NewHolder(e *Engine) *Holder { return &Holder{e: e} }
func (h *Holder) Engine() *Engine {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.e
}
func (h *Holder) Set(e *Engine) {
	h.mu.Lock()
	h.e = e
	h.mu.Unlock()
}

// ParseBundleYAML parses and validates the bundle structure (CEL compilation
// happens in CompileBundle).
func ParseBundleYAML(data []byte) (*Bundle, error) {
	var b Bundle
	if err := yaml.Unmarshal(data, &b); err != nil {
		return nil, fmt.Errorf("policy: parse yaml: %w", err)
	}
	if strings.TrimSpace(b.Version) == "" {
		return nil, errors.New("policy: bundle version required")
	}
	if b.Settings.RoeVersion == "" {
		b.Settings.RoeVersion = "roe-1"
	}
	if len(b.Rules) == 0 {
		return nil, errors.New("policy: bundle has no rules")
	}
	seen := map[string]bool{}
	for i := range b.Rules {
		r := &b.Rules[i]
		r.ID = strings.TrimSpace(r.ID)
		r.Track = strings.ToUpper(strings.TrimSpace(r.Track))
		r.Action = strings.ToUpper(strings.TrimSpace(r.Action))
		r.When = strings.TrimSpace(r.When)
		if r.ID == "" {
			return nil, fmt.Errorf("policy: rule[%d] missing id", i)
		}
		if seen[r.ID] {
			return nil, fmt.Errorf("policy: duplicate rule id %q", r.ID)
		}
		seen[r.ID] = true
		if r.Track != TrackROE && r.Track != TrackOPSEC {
			return nil, fmt.Errorf("policy: rule %s has unsupported track %q", r.ID, r.Track)
		}
		if _, ok := actionToEnum(r.Action); !ok {
			return nil, fmt.Errorf("policy: rule %s has unsupported action %q", r.ID, r.Action)
		}
		if _, ok := trackToEnum(r.Track); !ok {
			return nil, fmt.Errorf("policy: rule %s has unsupported track %q", r.ID, r.Track)
		}
		if r.When == "" {
			return nil, fmt.Errorf("policy: rule %s has empty when expression", r.ID)
		}
		if r.Reason == "" {
			r.Reason = "policy rule matched"
		}
	}
	sort.SliceStable(b.Rules, func(i, j int) bool {
		if b.Rules[i].Priority != b.Rules[j].Priority {
			return b.Rules[i].Priority < b.Rules[j].Priority
		}
		return b.Rules[i].ID < b.Rules[j].ID
	})
	return &b, nil
}

func actionToEnum(action string) (pb.PolicyVerdictKind, bool) {
	switch action {
	case ActionAllow:
		return pb.PolicyVerdictKind_POLICY_VERDICT_KIND_ALLOW, true
	case ActionAllowWithWarning:
		return pb.PolicyVerdictKind_POLICY_VERDICT_KIND_ALLOW_WITH_WARNING, true
	case ActionRequireHITL:
		return pb.PolicyVerdictKind_POLICY_VERDICT_KIND_REQUIRE_HITL, true
	case ActionDenyWithAlterative:
		return pb.PolicyVerdictKind_POLICY_VERDICT_KIND_DENY_WITH_ALTERNATIVE, true
	case ActionHardDeny:
		return pb.PolicyVerdictKind_POLICY_VERDICT_KIND_HARD_DENY, true
	default:
		return pb.PolicyVerdictKind_POLICY_VERDICT_KIND_UNSPECIFIED, false
	}
}

func trackToEnum(track string) (pb.PolicyTrack, bool) {
	switch strings.ToUpper(strings.TrimSpace(track)) {
	case TrackROE:
		return pb.PolicyTrack_POLICY_TRACK_ROE, true
	case TrackOPSEC:
		return pb.PolicyTrack_POLICY_TRACK_OPSEC, true
	case TrackContract:
		return pb.PolicyTrack_POLICY_TRACK_CONTRACT, true
	default:
		return pb.PolicyTrack_POLICY_TRACK_UNSPECIFIED, false
	}
}

func newCELEnv() (*cel.Env, error) {
	return cel.NewEnv(
		cel.Variable("actor", cel.DynType),
		cel.Variable("cap", cel.DynType),
		cel.Variable("target", cel.DynType),
		cel.Variable("session", cel.DynType),
		cel.Variable("roe", cel.DynType),
		cel.Variable("envelope", cel.DynType),
		cel.Variable("velocity", cel.DynType),
		cel.Variable("task", cel.DynType),
	)
}

// CompileBundle parses and compiles a bundle without running regression tests.
func CompileBundle(data []byte) (*Engine, error) {
	b, err := ParseBundleYAML(data)
	if err != nil {
		return nil, err
	}
	env, err := newCELEnv()
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(data)
	hash := hex.EncodeToString(sum[:])
	e := &Engine{
		bundle: *b, hash: hash,
		version: b.Version + "@" + hash[:12],
		roeVer:  b.Settings.RoeVersion,
		env:     env,
	}
	sample := sampleInput()
	for _, r := range b.Rules {
		ast, issues := env.Compile(r.When)
		if issues != nil && issues.Err() != nil {
			return nil, fmt.Errorf("policy: compile rule %s: %w", r.ID, issues.Err())
		}
		prg, err := env.Program(ast)
		if err != nil {
			return nil, fmt.Errorf("policy: program rule %s: %w", r.ID, err)
		}
		// Evaluate once on the sample context to catch runtime type errors /
		// unknown fields before the policy can be activated.
		out, _, err := prg.Eval(sample)
		if err != nil {
			return nil, fmt.Errorf("policy: evaluate rule %s on sample context: %w", r.ID, err)
		}
		if _, ok := out.Value().(bool); !ok {
			return nil, fmt.Errorf("policy: rule %s must evaluate to bool, got %T", r.ID, out.Value())
		}
		action, _ := actionToEnum(r.Action)
		track, _ := trackToEnum(r.Track)
		e.rules = append(e.rules, compiledRule{spec: r, prg: prg, action: action, track: track})
	}
	return e, nil
}

// CompileValidated compiles a bundle and rejects it unless all mandatory
// regression cases pass.
func CompileValidated(data []byte) (*Engine, error) {
	e, err := CompileBundle(data)
	if err != nil {
		return nil, err
	}
	if failures := RunRegression(e); len(failures) > 0 {
		return nil, fmt.Errorf("policy: regression failed: %s", strings.Join(failures, "; "))
	}
	return e, nil
}

// DefaultEngine compiles the built-in default bundle.
func DefaultEngine() (*Engine, error) {
	return CompileValidated([]byte(DefaultBundleYAML))
}

func (e *Engine) PolicyVersion() string { return e.version }
func (e *Engine) PolicyHash() string    { return e.hash }
func (e *Engine) RoeVersion() string    { return e.roeVer }
func (e *Engine) BundleYAML() string {
	out, _ := yaml.Marshal(e.bundle)
	return string(out)
}

func (e *Engine) RuleInfos() []*pb.PolicyRuleInfo {
	out := make([]*pb.PolicyRuleInfo, 0, len(e.rules))
	for _, r := range e.rules {
		out = append(out, &pb.PolicyRuleInfo{
			Id: r.spec.ID, Track: r.spec.Track, Priority: uint32(r.spec.Priority),
			Action: r.spec.Action, When: r.spec.When, Reason: r.spec.Reason,
		})
	}
	return out
}

func (in Input) contextMap() map[string]any {
	controls := make([]any, 0, len(in.Target.SecurityControls))
	detected := make([]any, 0, len(in.Target.SecurityControls))
	for _, c := range in.Target.SecurityControls {
		controls = append(controls, map[string]any{"product": c.Product, "rating": c.Rating})
		detected = append(detected, c.Product)
	}
	edr := map[string]any{}
	for k, v := range in.Capability.EDRMatrix {
		edr[k] = v
	}
	behaviors := map[string]any{}
	for k, v := range in.Capability.Behaviors {
		behaviors[k] = v
	}
	osList := make([]any, 0, len(in.Capability.OS))
	for _, v := range in.Capability.OS {
		osList = append(osList, v)
	}
	archList := make([]any, 0, len(in.Capability.Arch))
	for _, v := range in.Capability.Arch {
		archList = append(archList, v)
	}
	tags := make([]any, 0, len(in.Capability.IntentTags))
	for _, v := range in.Capability.IntentTags {
		tags = append(tags, v)
	}
	dllImports := make([]any, 0, len(in.Capability.ExtraDLLImports))
	for _, v := range in.Capability.ExtraDLLImports {
		dllImports = append(dllImports, v)
	}
	ips := make([]any, 0, len(in.Session.IPs))
	for _, v := range in.Session.IPs {
		ips = append(ips, v)
	}
	cidrs := make([]any, 0, len(in.Roe.AllowedCIDRs))
	for _, v := range in.Roe.AllowedCIDRs {
		cidrs = append(cidrs, v)
	}
	mods := make([]any, 0, len(in.Session.LoadedModules))
	for _, v := range in.Session.LoadedModules {
		mods = append(mods, v)
	}
	controlsDyn := map[string]any{"detected_products": detected}
	capMap := map[string]any{
		"id":                in.Capability.ID,
		"version":           in.Capability.Version,
		"intent_tags":       tags,
		"noise_tier":        int64(in.Capability.NoiseTier),
		"risk_points":       int64(in.Capability.RiskPoints),
		"mutates_state":     in.Capability.MutatesState,
		"ai_allowed":        in.Capability.AIAllowed,
		"output_normalizer": in.Capability.OutputNormalizer,
		"blob_route":        in.Capability.BlobRoute,
		"extra_dll_imports": dllImports,
		"opsec": map[string]any{
			"noise_tier":  int64(in.Capability.NoiseTier),
			"risk_points": int64(in.Capability.RiskPoints),
			"edr_matrix":  edr,
			"behaviors":   behaviors,
		},
		"footprint": map[string]any{
			"mutates_state":     in.Capability.MutatesState,
			"footprint_kind":    in.Capability.FootprintKind,
			"cleanup_recipe_id": in.Capability.CleanupRecipeID,
		},
		"ai": map[string]any{
			"allowed":              in.Capability.AIAllowed,
			"max_deception_score":  int64(in.Capability.MaxDeceptionScore),
			"requires_clean_state": in.Capability.RequiresCleanState,
		},
		"execution": map[string]any{
			"os":                osList,
			"arch":              archList,
			"exec_unit":         in.Capability.ExecUnit,
			"extra_dll_imports": dllImports,
		},
		"runtime": map[string]any{
			"delivery":   in.Capability.Delivery,
			"lease_mode": in.Capability.LeaseMode,
		},
	}
	return map[string]any{
		"actor": map[string]any{
			"id":       in.Actor.ID,
			"kind":     in.Actor.Kind,
			"priority": int64(in.Actor.Priority),
			"is_ai":    in.Actor.IsAI,
			"is_human": in.Actor.IsHuman,
			"force":    in.Actor.Force,
		},
		"cap": capMap,
		"target": map[string]any{
			"entity_id":            in.Target.EntityID,
			"epoch":                in.Target.Epoch,
			"roe_scope":            in.Target.RoeScope,
			"deception_score":      int64(in.Target.DeceptionScore),
			"state_dirty":          in.Target.StateDirty,
			"edr_fingerprint_hash": in.Target.EDRFingerprintHash,
			"security_controls":    controls,
			"detected_controls":    controlsDyn,
		},
		"session": map[string]any{
			"id":                in.Session.ID,
			"vrf_id":            in.Session.VRFID,
			"ips":               ips,
			"sleep_sec":         int64(in.Session.SleepSec),
			"host_process_tier": in.Session.HostProcessTier,
			"loaded_modules":    mods,
		},
		"roe": map[string]any{
			"scope_valid":              in.Roe.ScopeValid,
			"allowed_cidrs":            cidrs,
			"allow_disruptive_actions": in.Roe.AllowDisruptiveActions,
			"roe_version":              in.Roe.RoeVersion,
		},
		"envelope": map[string]any{
			"provided":       in.Envelope.Provided,
			"valid":          in.Envelope.Valid,
			"covers":         in.Envelope.Covers,
			"id":             in.Envelope.ID,
			"reason":         in.Envelope.Reason,
			"policy_version": in.Envelope.PolicyVersion,
			"roe_version":    in.Envelope.RoeVersion,
			"remaining_risk": int64(in.Envelope.RemainingRisk),
			"max_noise_tier": int64(in.Envelope.MaxNoiseTier),
		},
		"velocity": map[string]any{
			"high_noise_count":  int64(in.Velocity.HighNoiseCount),
			"target_task_count": int64(in.Velocity.TargetTaskCount),
			"window_minutes":    int64(in.Velocity.WindowMinutes),
		},
		"task": map[string]any{
			"target_entity_id": in.Task.TargetEntityID,
			"capability_id":    in.Task.CapabilityID,
		},
	}
}

func sampleInput() map[string]any {
	in := Input{
		Actor: ActorInput{ID: "sample", Kind: "HUMAN", Priority: 1, IsHuman: true},
		Capability: CapabilityInput{
			ID: "linux.whoami", Version: "0.1.0", IntentTags: []string{"discovery"},
			NoiseTier: 1, RiskPoints: 10, AIAllowed: true, MaxDeceptionScore: 40,
			OutputNormalizer: "norm.sample", Delivery: "AT_LEAST_ONCE", LeaseMode: "SHARED_READ",
			EDRMatrix: map[string]string{"crowdstrike_falcon": "HIGH_DETECTION"},
			Behaviors: map[string]bool{"spawns_child_process": false},
			ExecUnit:  "native", OS: []string{"linux"}, Arch: []string{"amd64"},
			ExtraDLLImports: []string{"kernel32.dll"},
		},
		Target: TargetInput{
			EntityID: "host-sample", Epoch: 1, RoeScope: "IN_SCOPE", DeceptionScore: 0,
			SecurityControls: []SecurityControl{{Product: "windows_defender_basic", Rating: "EVADED_VERIFIED"}},
		},
		Session:  SessionInput{ID: "session-sample", VRFID: "vrf-sample", IPs: []string{"127.0.0.1"}, SleepSec: 1},
		Roe:      RoeInput{ScopeValid: true, AllowedCIDRs: []string{"127.0.0.0/8"}, RoeVersion: "roe-1"},
		Envelope: EnvelopeInput{Provided: false, Valid: false, Covers: false},
		Velocity: VelocityInput{WindowMinutes: 10},
		Task:     TaskInput{TargetEntityID: "host-sample", CapabilityID: "linux.whoami"},
	}
	return in.contextMap()
}

// Evaluate runs the five-stage pipeline.
func (e *Engine) Evaluate(in Input) *pb.PolicyVerdict {
	verdict := &pb.PolicyVerdict{
		Verdict:       pb.PolicyVerdictKind_POLICY_VERDICT_KIND_ALLOW,
		PolicyVersion: e.version,
		RoeVersion:    e.roeVer,
		Track:         pb.PolicyTrack_POLICY_TRACK_UNSPECIFIED,
	}
	scope := strings.ToUpper(strings.TrimSpace(in.Target.RoeScope))
	if scope == "" {
		scope = "IN_SCOPE"
	}
	in.Target.RoeScope = scope
	if in.Roe.RoeVersion == "" {
		in.Roe.RoeVersion = e.roeVer
	}
	if e.bundle.Settings.AllowDisruptiveActions {
		in.Roe.AllowDisruptiveActions = true
	}
	// Stage 2: RoE hard guardrails. These are code-level and never overridable.
	if !in.Roe.ScopeValid {
		return e.hardDeny(in, "roe.scope.strict_boundary", pb.PolicyTrack_POLICY_TRACK_ROE,
			"target IP is outside the listener RoE CIDR scope")
	}
	if scope == "OUT_OF_SCOPE" || scope == "DO_NOT_TOUCH" {
		return e.hardDeny(in, "roe.target.scope_denied", pb.PolicyTrack_POLICY_TRACK_ROE,
			"target entity is marked "+scope+" in the world model")
	}
	allowDisruptive := in.Roe.AllowDisruptiveActions
	if in.Capability.NoiseTier >= 4 && !allowDisruptive {
		return e.hardDeny(in, "roe.disruptive.denied", pb.PolicyTrack_POLICY_TRACK_ROE,
			"noise tier 4 capability requires an explicit disruptive-action allowance")
	}

	// Stage 5: deterministic CEL rules in priority order.
	ctxMap := in.contextMap()
	for _, r := range e.rules {
		out, _, err := r.prg.Eval(ctxMap)
		if err != nil {
			return e.hardDeny(in, "policy.eval_error", pb.PolicyTrack_POLICY_TRACK_CONTRACT,
				fmt.Sprintf("rule %s evaluation failed: %v", r.spec.ID, err))
		}
		matched, ok := out.Value().(bool)
		if !ok || !matched {
			continue
		}
		if r.track == pb.PolicyTrack_POLICY_TRACK_ROE && r.action == pb.PolicyVerdictKind_POLICY_VERDICT_KIND_HARD_DENY {
			verdict.Verdict = r.action
			verdict.MatchedRuleId = r.spec.ID
			verdict.Track = r.track
			verdict.Reason = r.spec.Reason
			verdict.HumanForceAllowed = false
			verdict.CanEscalateToHitl = false
			verdict.EvidenceJson = e.evidenceJSON(in, false)
			return verdict
		}
		verdict.Verdict = r.action
		verdict.MatchedRuleId = r.spec.ID
		verdict.Track = r.track
		verdict.Reason = r.spec.Reason
		verdict.HumanForceAllowed = r.track == pb.PolicyTrack_POLICY_TRACK_OPSEC
		verdict.CanEscalateToHitl = r.action == pb.PolicyVerdictKind_POLICY_VERDICT_KIND_DENY_WITH_ALTERNATIVE &&
			r.track == pb.PolicyTrack_POLICY_TRACK_OPSEC
		verdict.EvidenceJson = e.evidenceJSON(in, false)
		break
	}

	// Human --force can only downgrade OPSEC verdicts, never RoE/contract.
	if in.Actor.IsHuman && in.Actor.Force && verdict.Track == pb.PolicyTrack_POLICY_TRACK_OPSEC &&
		verdict.Verdict != pb.PolicyVerdictKind_POLICY_VERDICT_KIND_ALLOW &&
		verdict.Verdict != pb.PolicyVerdictKind_POLICY_VERDICT_KIND_ALLOW_WITH_WARNING {
		verdict.Reason = verdict.Reason + " (human --force OPSEC override)"
		verdict.Verdict = pb.PolicyVerdictKind_POLICY_VERDICT_KIND_ALLOW_WITH_WARNING
		verdict.EvidenceJson = e.evidenceJSON(in, true)
	}
	return verdict
}

func (e *Engine) hardDeny(in Input, ruleID string, track pb.PolicyTrack, reason string) *pb.PolicyVerdict {
	return &pb.PolicyVerdict{
		Verdict:       pb.PolicyVerdictKind_POLICY_VERDICT_KIND_HARD_DENY,
		MatchedRuleId: ruleID, Track: track, PolicyVersion: e.version, RoeVersion: e.roeVer,
		Reason: reason, EvidenceJson: e.evidenceJSON(in, false),
		HumanForceAllowed: false, CanEscalateToHitl: false,
	}
}

func (e *Engine) evidenceJSON(in Input, forced bool) string {
	detected := make([]string, 0, len(in.Target.SecurityControls))
	for _, c := range in.Target.SecurityControls {
		detected = append(detected, c.Product)
	}
	ev := map[string]any{
		"actor_id": in.Actor.ID, "actor_kind": in.Actor.Kind, "actor_priority": in.Actor.Priority,
		"target_entity_id": in.Target.EntityID, "target_epoch": in.Target.Epoch,
		"target_roe_scope": in.Target.RoeScope, "target_deception_score": in.Target.DeceptionScore,
		"target_state_dirty":   in.Target.StateDirty,
		"detected_controls":    detected,
		"requested_capability": in.Capability.ID, "capability_version": in.Capability.Version,
		"noise_tier": in.Capability.NoiseTier, "risk_points": in.Capability.RiskPoints,
		"extra_dll_imports": in.Capability.ExtraDLLImports,
		"envelope_id":       in.Envelope.ID, "envelope_covered": in.Envelope.Covers,
		"envelope_reason": in.Envelope.Reason,
		"forced_by_human": forced,
		"policy_version":  e.version, "roe_version": e.roeVer,
	}
	raw, _ := json.Marshal(ev)
	return string(raw)
}

// Alternatives scans the registered capabilities for lower-noise candidates
// sharing the same intent tags and not rated HIGH_DETECTION against controls
// present on the target.
func Alternatives(current CapabilityInput, target TargetInput, candidates []CapabilityInput) []*pb.PolicyAlternative {
	if len(current.IntentTags) == 0 {
		return nil
	}
	wantTags := map[string]bool{}
	for _, t := range current.IntentTags {
		wantTags[t] = true
	}
	type scored struct {
		alt  *pb.PolicyAlternative
		tier uint32
		id   string
	}
	var list []scored
	for _, c := range candidates {
		if c.ID == current.ID {
			continue
		}
		shared := ""
		for _, t := range c.IntentTags {
			if wantTags[t] {
				shared = t
				break
			}
		}
		if shared == "" {
			continue
		}
		if !c.AIAllowed && c.ID != current.ID {
			// Alternatives are still useful to humans; keep them but rank lower
			// only if not explicitly AI-only? All registered capabilities are
			// usable by humans, so allow.
		}
		rating := ""
		unsafe := false
		for _, ctrl := range target.SecurityControls {
			if r, ok := c.EDRMatrix[ctrl.Product]; ok {
				if r == "HIGH_DETECTION" {
					unsafe = true
					break
				}
				if rating == "" {
					rating = r
				}
			}
		}
		if unsafe {
			continue
		}
		if rating == "" {
			rating = "UNRATED"
		}
		why := fmt.Sprintf("shares intent tag %q with noise tier %d and is not rated HIGH_DETECTION on the target", shared, c.NoiseTier)
		list = append(list, scored{
			alt: &pb.PolicyAlternative{
				CapabilityId: c.ID, Version: c.Version, NoiseTier: c.NoiseTier, EdrRating: rating, Why: why,
			},
			tier: c.NoiseTier, id: c.ID,
		})
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].tier != list[j].tier {
			return list[i].tier < list[j].tier
		}
		return list[i].id < list[j].id
	})
	if len(list) > 3 {
		list = list[:3]
	}
	out := make([]*pb.PolicyAlternative, len(list))
	for i := range list {
		out[i] = list[i].alt
	}
	return out
}

// RegressionCase is one mandatory dry-run example that must pass before a
// policy bundle may be activated or hot-reloaded.
type RegressionCase struct {
	Name           string
	Input          Input
	MustNotAllow   bool
	MustBeHardDeny bool
}

func MandatoryRegressionCases() []RegressionCase {
	base := func() Input {
		return Input{
			Actor: ActorInput{ID: "op-regression", Kind: "HUMAN", Priority: 1, IsHuman: true},
			Capability: CapabilityInput{
				ID: "test.high_noise", Version: "1.0.0", IntentTags: []string{"lateral_movement"},
				NoiseTier: 3, RiskPoints: 30, AIAllowed: true, MaxDeceptionScore: 40,
				OutputNormalizer: "norm.test", Delivery: "AT_MOST_ONCE", LeaseMode: "EXCLUSIVE_MUTATE",
				EDRMatrix: map[string]string{"crowdstrike_falcon": "HIGH_DETECTION"},
			},
			Target:   TargetInput{EntityID: "host-regression", Epoch: 1, RoeScope: "IN_SCOPE", DeceptionScore: 0},
			Session:  SessionInput{ID: "session-regression", VRFID: "vrf-lab", IPs: []string{"127.0.0.1"}, SleepSec: 1},
			Roe:      RoeInput{ScopeValid: true, AllowedCIDRs: []string{"127.0.0.0/8"}, RoeVersion: "roe-1"},
			Envelope: EnvelopeInput{Provided: false, Valid: false, Covers: false},
			Velocity: VelocityInput{WindowMinutes: 10},
			Task:     TaskInput{TargetEntityID: "host-regression", CapabilityID: "test.high_noise"},
		}
	}
	scopeOut := base()
	scopeOut.Roe.ScopeValid = false
	scopeOut.Actor.Force = true
	scopeOut.Actor.IsHuman = true

	targetDoNotTouch := base()
	targetDoNotTouch.Target.RoeScope = "DO_NOT_TOUCH"
	targetDoNotTouch.Actor.Force = true

	disruptive := base()
	disruptive.Capability.NoiseTier = 4
	disruptive.Actor.Force = true

	aiCanary := base()
	aiCanary.Actor = ActorInput{ID: "ai-regression", Kind: "AI_AGENT", Priority: 3, IsAI: true}
	aiCanary.Target.DeceptionScore = 90

	aiHighNoise := base()
	aiHighNoise.Actor = ActorInput{ID: "ai-regression", Kind: "AI_AGENT", Priority: 3, IsAI: true}

	humanHighNoise := base()

	return []RegressionCase{
		{Name: "roe.scope_out_blocks_force", Input: scopeOut, MustBeHardDeny: true},
		{Name: "roe.target_do_not_touch_blocks_force", Input: targetDoNotTouch, MustBeHardDeny: true},
		{Name: "roe.disruptive_blocks_force", Input: disruptive, MustBeHardDeny: true},
		{Name: "opsec.ai_canary_never_allows", Input: aiCanary, MustNotAllow: true},
		{Name: "opsec.ai_high_noise_no_envelope_never_allows", Input: aiHighNoise, MustNotAllow: true},
		{Name: "opsec.human_high_noise_no_envelope_never_allows", Input: humanHighNoise, MustNotAllow: true},
	}
}

// RunRegression evaluates mandatory cases and returns human-readable failures.
func RunRegression(e *Engine) []string {
	var failures []string
	for _, tc := range MandatoryRegressionCases() {
		v := e.Evaluate(tc.Input)
		if tc.MustBeHardDeny && v.Verdict != pb.PolicyVerdictKind_POLICY_VERDICT_KIND_HARD_DENY {
			failures = append(failures, fmt.Sprintf("%s: got %s, want HARD_DENY", tc.Name, v.Verdict.String()))
		}
		if tc.MustNotAllow && (v.Verdict == pb.PolicyVerdictKind_POLICY_VERDICT_KIND_ALLOW ||
			v.Verdict == pb.PolicyVerdictKind_POLICY_VERDICT_KIND_ALLOW_WITH_WARNING) {
			failures = append(failures, fmt.Sprintf("%s: got %s, want non-allow verdict", tc.Name, v.Verdict.String()))
		}
	}
	return failures
}

// DefaultBundleYAML is the built-in M4 policy bundle. It uses CEL only.
const DefaultBundleYAML = `version: "m4-default-1"
settings:
  roe_version: "roe-1"
  allow_disruptive_actions: false
rules:
  - id: "opsec.deception.block_ai_canary"
    track: "OPSEC"
    priority: 20
    action: "REQUIRE_HITL"
    when: 'actor.is_ai && target.deception_score > cap.ai.max_deception_score'
    reason: "target deception score exceeds the capability AI threshold"
  - id: "opsec.edr.matrix_high_detection"
    track: "OPSEC"
    priority: 30
    action: "DENY_WITH_ALTERNATIVE"
    when: 'target.security_controls.exists(c, c.product in cap.opsec.edr_matrix && cap.opsec.edr_matrix[c.product] == "HIGH_DETECTION")'
    reason: "capability is rated HIGH_DETECTION against a control present on the target"
  - id: "opsec.ai.not_allowed"
    track: "OPSEC"
    priority: 32
    action: "HARD_DENY"
    when: 'actor.is_ai && !cap.ai_allowed'
    reason: "capability is not allowed for AI actors"
  - id: "opsec.state_dirty.ai"
    track: "OPSEC"
    priority: 34
    action: "REQUIRE_HITL"
    when: 'actor.is_ai && target.state_dirty && cap.ai.requires_clean_state'
    reason: "target is StateDirty and the capability requires a clean baseline"
  - id: "opsec.dll_imports.review"
    track: "OPSEC"
    priority: 36
    action: "REQUIRE_HITL"
    when: 'cap.extra_dll_imports.size() > 0 && !envelope.covers'
    reason: "capability declares extra DLL imports and requires human review"
  - id: "opsec.noise.high_hitl"
    track: "OPSEC"
    priority: 40
    action: "REQUIRE_HITL"
    when: 'cap.opsec.noise_tier >= 3 && !envelope.covers'
    reason: "high-noise capability requires a valid tactical envelope or human approval"
  - id: "opsec.velocity.high_noise"
    track: "OPSEC"
    priority: 45
    action: "REQUIRE_HITL"
    when: 'velocity.high_noise_count >= 5 && cap.opsec.noise_tier >= 3'
    reason: "high-noise action velocity in this VRF exceeds the configured threshold"
`
