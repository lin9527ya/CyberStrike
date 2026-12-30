package policy

import (
	"encoding/json"
	"strings"
	"testing"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

func TestExtraDLLImportsRuleAndEvidence(t *testing.T) {
	eng, err := DefaultEngine()
	if err != nil {
		t.Fatal(err)
	}
	in := Input{
		Actor: ActorInput{ID: "op", Kind: "HUMAN", Priority: 1, IsHuman: true},
		Capability: CapabilityInput{
			ID: "linux.bof_pe", Version: "0.1.0", NoiseTier: 2, RiskPoints: 20, AIAllowed: true,
			Delivery: "AT_MOST_ONCE", LeaseMode: "EXCLUSIVE_MUTATE", ExecUnit: "bof_pe",
			OS: []string{"windows"}, Arch: []string{"amd64"},
			ExtraDLLImports:  []string{"kernel32.dll", "advapi32.dll"},
			OutputNormalizer: "norm.test", EDRMatrix: map[string]string{"crowdstrike_falcon": "MEDIUM_DETECTION"},
		},
		Target:   TargetInput{EntityID: "host-1", Epoch: 1, RoeScope: "IN_SCOPE"},
		Session:  SessionInput{ID: "s-1", VRFID: "vrf-1", IPs: []string{"127.0.0.1"}, SleepSec: 1},
		Roe:      RoeInput{ScopeValid: true, AllowedCIDRs: []string{"127.0.0.0/8"}, RoeVersion: "roe-1"},
		Velocity: VelocityInput{WindowMinutes: 10},
		Task:     TaskInput{TargetEntityID: "host-1", CapabilityID: "linux.bof_pe"},
	}
	v := eng.Evaluate(in)
	if v.Verdict != pb.PolicyVerdictKind_POLICY_VERDICT_KIND_REQUIRE_HITL || v.MatchedRuleId != "opsec.dll_imports.review" {
		t.Fatalf("extra dll imports verdict=%s rule=%s reason=%s", v.Verdict, v.MatchedRuleId, v.Reason)
	}
	if !strings.Contains(v.EvidenceJson, `"extra_dll_imports"`) || !strings.Contains(v.EvidenceJson, "advapi32.dll") {
		t.Fatalf("evidence missing extra_dll_imports: %s", v.EvidenceJson)
	}
	var ev map[string]any
	if err := json.Unmarshal([]byte(v.EvidenceJson), &ev); err != nil {
		t.Fatal(err)
	}

	// A covering envelope bypasses the DLL review rule (and noise stays below 3).
	covered := in
	covered.Envelope = EnvelopeInput{Provided: true, Valid: true, Covers: true, ID: "env-1"}
	if got := eng.Evaluate(covered); got.Verdict != pb.PolicyVerdictKind_POLICY_VERDICT_KIND_ALLOW {
		t.Fatalf("covered verdict=%s rule=%s", got.Verdict, got.MatchedRuleId)
	}
	// Human --force only downgrades OPSEC to ALLOW_WITH_WARNING.
	forced := in
	forced.Actor.Force = true
	if got := eng.Evaluate(forced); got.Verdict != pb.PolicyVerdictKind_POLICY_VERDICT_KIND_ALLOW_WITH_WARNING {
		t.Fatalf("forced verdict=%s", got.Verdict)
	}
	// Capabilities without extra DLL imports keep the normal allow path.
	plain := in
	plain.Capability.ExtraDLLImports = nil
	if got := eng.Evaluate(plain); got.Verdict != pb.PolicyVerdictKind_POLICY_VERDICT_KIND_ALLOW {
		t.Fatalf("plain verdict=%s rule=%s", got.Verdict, got.MatchedRuleId)
	}
}
