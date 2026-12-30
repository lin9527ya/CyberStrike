package task

import (
	"strings"
	"testing"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/capability"
)

func TestBOFPECapabilityExtraDLLGovernance(t *testing.T) {
	capDef, ok := capability.Lookup("linux.bof_pe")
	if !ok {
		t.Fatal("linux.bof_pe not registered")
	}
	if capDef.ExecUnit != pb.ExecUnit_EXEC_UNIT_BOF_PE || len(capDef.ExtraDLLImports) == 0 ||
		capDef.AIAllowed || !capDef.RequiresCleanState ||
		capDef.LeaseMode != pb.LeaseMode_LEASE_MODE_EXCLUSIVE_MUTATE {
		t.Fatalf("linux.bof_pe definition = %+v", capDef)
	}
	if got := builtinToPolicyCapability(capDef); len(got.ExtraDLLImports) != len(capDef.ExtraDLLImports) || got.ExecUnit != "bof_pe" {
		t.Fatalf("policy capability mapping = %+v", got)
	}

	h := newHarness(t)
	sid := h.checkin(t, "implant-bofpe-gov", "machine-bofpe-gov", []string{"127.0.0.1"})
	params := `{"path":"C:\\temp\\module.dll","args":"hello"}`
	created, err := h.eng.Create(h.ctx, CreateInput{
		SessionID: sid, CapabilityID: "linux.bof_pe", ParamsJSON: []byte(params),
		IdempotencyKey: "idem-bofpe-human", TraceID: "trace-bofpe-human", ActorID: "alice",
	})
	if err != nil {
		t.Fatalf("human create: %v", err)
	}
	if created.GetState() != pb.TaskState_TASK_STATE_PENDING_APPROVAL || created.GetApprovalId() == "" {
		t.Fatalf("state=%v approval=%q verdict=%+v", created.GetState(), created.GetApprovalId(), created.GetPolicyVerdict())
	}
	if rule := created.GetPolicyVerdict().GetMatchedRuleId(); rule != "opsec.dll_imports.review" {
		t.Fatalf("matched rule=%q, want opsec.dll_imports.review", rule)
	}
	if !strings.Contains(created.GetPolicyVerdict().GetEvidenceJson(), "kernel32.dll") {
		t.Fatalf("policy evidence missing extra DLL imports: %s", created.GetPolicyVerdict().GetEvidenceJson())
	}

	aiRejected, err := h.eng.Create(h.ctx, CreateInput{
		SessionID: sid, CapabilityID: "linux.bof_pe", ParamsJSON: []byte(params),
		IdempotencyKey: "idem-bofpe-ai", TraceID: "trace-bofpe-ai",
		ActorID: "ai-agent", ActorKind: pb.ActorKind_ACTOR_KIND_AI_AGENT,
	})
	if err != nil {
		t.Fatalf("AI create: %v", err)
	}
	if aiRejected.GetState() != pb.TaskState_TASK_STATE_REJECTED_POLICY ||
		aiRejected.GetPolicyVerdict().GetMatchedRuleId() != "opsec.ai.not_allowed" {
		t.Fatalf("AI state=%v rule=%q", aiRejected.GetState(), aiRejected.GetPolicyVerdict().GetMatchedRuleId())
	}
	if _, err := h.eng.DecideApproval(h.ctx, created.GetTaskId(), true, "alice", "bof-pe reviewed"); err != nil {
		t.Fatalf("approve: %v", err)
	}
	task, err := h.eng.GetTask(h.ctx, created.GetTaskId())
	if err != nil {
		t.Fatalf("get approved task: %v", err)
	}
	if task.GetState() != pb.TaskState_TASK_STATE_QUEUED {
		t.Fatalf("approved state=%v, want QUEUED", task.GetState())
	}
}
