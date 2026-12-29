package policy

import (
	"strings"
	"testing"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

func evalBase() Input {
	return Input{
		Actor: ActorInput{ID: "op-1", Kind: "HUMAN", Priority: 1, IsHuman: true},
		Capability: CapabilityInput{
			ID: "linux.upload", Version: "0.2.0", IntentTags: []string{"file_transfer"},
			NoiseTier: 3, RiskPoints: 30, MutatesState: true, AIAllowed: true,
			MaxDeceptionScore: 40, OutputNormalizer: "norm.linux.upload.v1",
			Delivery: "AT_MOST_ONCE", LeaseMode: "EXCLUSIVE_MUTATE",
			EDRMatrix: map[string]string{"crowdstrike_falcon": "HIGH_DETECTION"},
		},
		Target:   TargetInput{EntityID: "host-1", Epoch: 3, RoeScope: "IN_SCOPE", DeceptionScore: 0},
		Session:  SessionInput{ID: "sess-1", VRFID: "vrf-lab", IPs: []string{"127.0.0.1"}, SleepSec: 1},
		Roe:      RoeInput{ScopeValid: true, AllowedCIDRs: []string{"127.0.0.0/8"}, RoeVersion: "roe-1"},
		Envelope: EnvelopeInput{},
		Velocity: VelocityInput{WindowMinutes: 10},
		Task:     TaskInput{TargetEntityID: "host-1", CapabilityID: "linux.upload"},
	}
}

func TestDefaultPolicyPipeline(t *testing.T) {
	eng, err := DefaultEngine()
	if err != nil {
		t.Fatalf("DefaultEngine: %v", err)
	}
	if failures := RunRegression(eng); len(failures) != 0 {
		t.Fatalf("default bundle regression failures: %v", failures)
	}

	low := evalBase()
	low.Capability.ID, low.Capability.NoiseTier, low.Capability.MutatesState = "linux.whoami", 1, false
	if v := eng.Evaluate(low); v.Verdict != pb.PolicyVerdictKind_POLICY_VERDICT_KIND_ALLOW {
		t.Fatalf("low-noise human = %v (%s)", v.Verdict, v.Reason)
	}

	// High-noise human without envelope must be held for HITL.
	v := eng.Evaluate(evalBase())
	if v.Verdict != pb.PolicyVerdictKind_POLICY_VERDICT_KIND_REQUIRE_HITL ||
		v.MatchedRuleId != "opsec.noise.high_hitl" || !v.HumanForceAllowed {
		t.Fatalf("high-noise human = %+v", v)
	}

	// Valid envelope allows otherwise HITL action.
	withEnv := evalBase()
	withEnv.Envelope = EnvelopeInput{Provided: true, Valid: true, Covers: true, ID: "env-1", MaxNoiseTier: 3}
	if v := eng.Evaluate(withEnv); v.Verdict != pb.PolicyVerdictKind_POLICY_VERDICT_KIND_ALLOW {
		t.Fatalf("enveloped high-noise = %v (%s)", v.Verdict, v.Reason)
	}

	// Human --force bypasses OPSEC, but never RoE.
	forced := evalBase()
	forced.Actor.Force = true
	if v := eng.Evaluate(forced); v.Verdict != pb.PolicyVerdictKind_POLICY_VERDICT_KIND_ALLOW_WITH_WARNING {
		t.Fatalf("forced high-noise human = %v", v.Verdict)
	}
	roe := evalBase()
	roe.Roe.ScopeValid = false
	roe.Actor.Force = true
	if v := eng.Evaluate(roe); v.Verdict != pb.PolicyVerdictKind_POLICY_VERDICT_KIND_HARD_DENY ||
		v.MatchedRuleId != "roe.scope.strict_boundary" || v.HumanForceAllowed {
		t.Fatalf("ROE scope denial = %+v", v)
	}
	roeTarget := evalBase()
	roeTarget.Target.RoeScope = "DO_NOT_TOUCH"
	roeTarget.Actor.Force = true
	if v := eng.Evaluate(roeTarget); v.Verdict != pb.PolicyVerdictKind_POLICY_VERDICT_KIND_HARD_DENY {
		t.Fatalf("DO_NOT_TOUCH denial = %+v", v)
	}
	disruptive := evalBase()
	disruptive.Capability.NoiseTier = 4
	disruptive.Actor.Force = true
	if v := eng.Evaluate(disruptive); v.Verdict != pb.PolicyVerdictKind_POLICY_VERDICT_KIND_HARD_DENY {
		t.Fatalf("disruptive denial = %+v", v)
	}

	// AI deception gate.
	ai := evalBase()
	ai.Actor = ActorInput{ID: "ai-1", Kind: "AI_AGENT", Priority: 3, IsAI: true}
	ai.Target.DeceptionScore = 90
	if v := eng.Evaluate(ai); v.Verdict != pb.PolicyVerdictKind_POLICY_VERDICT_KIND_REQUIRE_HITL ||
		v.MatchedRuleId != "opsec.deception.block_ai_canary" {
		t.Fatalf("AI canary gate = %+v", v)
	}

	// AI actors are hard-denied on capabilities that are not AI-allowed, even
	// with a valid envelope covering the high-noise HITL gate.
	aiDisallowed := evalBase()
	aiDisallowed.Capability.AIAllowed = false
	aiDisallowed.Actor = ActorInput{ID: "ai-1", Kind: "AI_AGENT", Priority: 3, IsAI: true}
	aiDisallowed.Envelope = EnvelopeInput{Provided: true, Valid: true, Covers: true, ID: "env-1", MaxNoiseTier: 3}
	if v := eng.Evaluate(aiDisallowed); v.Verdict != pb.PolicyVerdictKind_POLICY_VERDICT_KIND_HARD_DENY ||
		v.MatchedRuleId != "opsec.ai.not_allowed" {
		t.Fatalf("AI disallowed capability verdict = %+v", v)
	}

	// EDR matrix triggers DENY_WITH_ALTERNATIVE with structured verdict.
	edr := evalBase()
	edr.Target.SecurityControls = []SecurityControl{{Product: "crowdstrike_falcon", Rating: "HIGH_DETECTION"}}
	if v := eng.Evaluate(edr); v.Verdict != pb.PolicyVerdictKind_POLICY_VERDICT_KIND_DENY_WITH_ALTERNATIVE ||
		v.MatchedRuleId != "opsec.edr.matrix_high_detection" || !v.CanEscalateToHitl {
		t.Fatalf("EDR gate = %+v", v)
	}
	if !strings.Contains(edr.Target.SecurityControls[0].Product, "crowdstrike") {
		t.Fatal("unexpected control")
	}
}

func TestWeakPolicyBundleRejectedByRegression(t *testing.T) {
	weak := `version: "weak"
settings:
  roe_version: "roe-1"
rules:
  - id: "allow.all"
    track: "OPSEC"
    priority: 100
    action: "ALLOW"
    when: 'true'
    reason: "allow everything"`
	if _, err := CompileValidated([]byte(weak)); err == nil {
		t.Fatal("weak policy bundle passed mandatory regression")
	}
	eng, err := CompileBundle([]byte(weak))
	if err != nil {
		t.Fatalf("compile weak: %v", err)
	}
	// Even a weak bundle cannot bypass code-level RoE gates.
	roe := evalBase()
	roe.Roe.ScopeValid = false
	roe.Actor.Force = true
	if v := eng.Evaluate(roe); v.Verdict != pb.PolicyVerdictKind_POLICY_VERDICT_KIND_HARD_DENY {
		t.Fatalf("weak bundle bypassed ROE: %+v", v)
	}
	// Syntax/type errors are rejected at compile time.
	bad := `version: "bad"
rules:
  - id: "x"
    track: "OPSEC"
    priority: 1
    action: "REQUIRE_HITL"
    when: 'unknown_variable == 1'
    reason: "undeclared variable"`
	if _, err := CompileBundle([]byte(bad)); err == nil {
		t.Fatal("CEL rule with undeclared variable compiled")
	}
}

func TestAlternatives(t *testing.T) {
	current := CapabilityInput{ID: "win.lateral.scm_exec", IntentTags: []string{"lateral_movement"}, NoiseTier: 3}
	cands := []CapabilityInput{
		{ID: "win.lateral.wmi", IntentTags: []string{"lateral_movement"}, Version: "1.0", NoiseTier: 2, EDRMatrix: map[string]string{"crowdstrike_falcon": "EVADED_VERIFIED"}},
		{ID: "win.lateral.highdetect", IntentTags: []string{"lateral_movement"}, Version: "1.0", NoiseTier: 2, EDRMatrix: map[string]string{"crowdstrike_falcon": "HIGH_DETECTION"}},
		{ID: "linux.whoami", IntentTags: []string{"discovery"}, Version: "0.1", NoiseTier: 1},
	}
	target := TargetInput{SecurityControls: []SecurityControl{{Product: "crowdstrike_falcon", Rating: "HIGH_DETECTION"}}}
	alts := Alternatives(current, target, cands)
	if len(alts) != 1 || alts[0].CapabilityId != "win.lateral.wmi" || alts[0].EdrRating != "EVADED_VERIFIED" {
		t.Fatalf("alternatives = %+v", alts)
	}
}
