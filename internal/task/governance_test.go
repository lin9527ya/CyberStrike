package task

import (
	"testing"
	"time"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

func TestHighNoiseHITLApprovalAndGuardInvalidation(t *testing.T) {
	h := newHarness(t)
	sid := h.checkin(t, "implant-1", "machine-1", []string{"127.0.0.1"})
	upload := `{"path":"/tmp/m4-upload.bin","data_base64":"aGk="}`

	created, err := h.eng.Create(h.ctx, CreateInput{
		SessionID: sid, CapabilityID: "linux.upload", ParamsJSON: []byte(upload),
		IdempotencyKey: "idem-hitl-1", TraceID: "trace-hitl-1", ActorID: "alice",
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if created.GetState() != pb.TaskState_TASK_STATE_PENDING_APPROVAL || created.GetApprovalId() == "" {
		t.Fatalf("state=%v approval=%q verdict=%v", created.GetState(), created.GetApprovalId(), created.GetPolicyVerdict())
	}
	if created.GetPolicyVerdict().GetMatchedRuleId() != "opsec.noise.high_hitl" {
		t.Fatalf("verdict = %+v", created.GetPolicyVerdict())
	}
	approvals, err := h.eng.ListApprovals(h.ctx, false)
	if err != nil || len(approvals) != 1 || approvals[0].GetTaskId() != created.GetTaskId() {
		t.Fatalf("pending approvals = %+v err=%v", approvals, err)
	}
	approved, err := h.eng.DecideApproval(h.ctx, created.GetTaskId(), true, "alice", "case reviewed")
	if err != nil {
		t.Fatalf("approve: %v", err)
	}
	if approved.GetState() != pb.TaskState_TASK_STATE_QUEUED {
		t.Fatalf("approved state = %v", approved.GetState())
	}
	dispatches, err := h.eng.DispatchForSession(h.ctx, sid)
	if err != nil || len(dispatches) != 1 {
		t.Fatalf("dispatch = %d err=%v", len(dispatches), err)
	}

	// A second pending approval is invalidated when the world model changes
	// while the operator is still deciding.
	second, err := h.eng.Create(h.ctx, CreateInput{
		SessionID: sid, CapabilityID: "linux.upload", ParamsJSON: []byte(upload),
		IdempotencyKey: "idem-hitl-2", TraceID: "trace-hitl-2", ActorID: "alice",
	})
	if err != nil || second.GetState() != pb.TaskState_TASK_STATE_PENDING_APPROVAL {
		t.Fatalf("second create state=%v err=%v", second.GetState(), err)
	}
	_ = h.checkin(t, "implant-2", "machine-2", []string{"127.0.0.1"})
	stale, err := h.eng.DecideApproval(h.ctx, second.GetTaskId(), true, "alice", "late")
	if err != nil {
		t.Fatalf("decide stale: %v", err)
	}
	if stale.GetState() != pb.TaskState_TASK_STATE_INVALIDATED_STALE {
		t.Fatalf("stale approval state = %v (%s)", stale.GetState(), stale.GetErrorDetail())
	}
}

func TestHumanForceAndEnvelopeBudget(t *testing.T) {
	h := newHarness(t)
	sid := h.checkin(t, "implant-1", "machine-1", []string{"127.0.0.1"})
	upload := `{"path":"/tmp/m4-env.bin","data_base64":"aGk="}`

	forced, err := h.eng.Create(h.ctx, CreateInput{
		SessionID: sid, CapabilityID: "linux.upload", ParamsJSON: []byte(upload),
		IdempotencyKey: "idem-force", TraceID: "trace-force", ActorID: "alice", Force: true,
	})
	if err != nil {
		t.Fatalf("forced create: %v", err)
	}
	if forced.GetState() != pb.TaskState_TASK_STATE_QUEUED ||
		forced.GetPolicyVerdict().GetVerdict() != pb.PolicyVerdictKind_POLICY_VERDICT_KIND_ALLOW_WITH_WARNING {
		t.Fatalf("forced state=%v verdict=%+v", forced.GetState(), forced.GetPolicyVerdict())
	}
	var dirty int
	if err := h.store.DB().QueryRow(`SELECT state_dirty FROM canonical_nodes WHERE entity_id = ?`, forced.GetTargetEntityId()).Scan(&dirty); err != nil {
		t.Fatal(err)
	}
	if dirty != 1 {
		t.Fatal("human force did not mark target state_dirty")
	}

	// AI cannot use force; envelope with budget 30 covers one linux.upload
	// (risk 30), the next one falls back to HITL.
	aiReject, err := h.eng.Create(h.ctx, CreateInput{
		SessionID: sid, CapabilityID: "linux.whoami", ParamsJSON: []byte(`{}`),
		IdempotencyKey: "idem-ai-force", TraceID: "trace-ai-force", ActorID: "ai-1",
		ActorKind: pb.ActorKind_ACTOR_KIND_AI_AGENT, Force: true,
	})
	if err == nil {
		t.Fatalf("AI force create unexpectedly succeeded: %+v", aiReject)
	}
	sid2 := h.checkin(t, "implant-env", "machine-env", []string{"127.0.0.1"})
	envID := "env-1"
	now := time.Now().UTC().UnixMilli()
	if _, err := h.store.DB().Exec(`
INSERT INTO envelopes (envelope_id, issued_by, vrf_id, capability_ids_json, intent_tags_json,
  max_noise_tier, risk_budget, risk_spent, roe_version, policy_version, status, issued_at, expires_at)
VALUES (?, 'alice', 'vrf-1', '["linux.upload"]', '[]', 3, 30, 0, ?, ?, 'ACTIVE', ?, ?)`,
		envID, h.eng.Policy().RoeVersion(), h.eng.Policy().PolicyVersion(), now, now+3600_000); err != nil {
		t.Fatal(err)
	}
	envTask, err := h.eng.Create(h.ctx, CreateInput{
		SessionID: sid2, CapabilityID: "linux.upload", ParamsJSON: []byte(upload),
		IdempotencyKey: "idem-env-1", TraceID: "trace-env-1", ActorID: "ai-1",
		ActorKind: pb.ActorKind_ACTOR_KIND_AI_AGENT, EnvelopeID: envID,
	})
	if err != nil || envTask.GetState() != pb.TaskState_TASK_STATE_QUEUED {
		t.Fatalf("enveloped task state=%v err=%v verdict=%+v", envTask.GetState(), err, envTask.GetPolicyVerdict())
	}
	second, err := h.eng.Create(h.ctx, CreateInput{
		SessionID: sid2, CapabilityID: "linux.upload", ParamsJSON: []byte(upload),
		IdempotencyKey: "idem-env-2", TraceID: "trace-env-2", ActorID: "ai-1",
		ActorKind: pb.ActorKind_ACTOR_KIND_AI_AGENT, EnvelopeID: envID,
	})
	if err != nil || second.GetState() != pb.TaskState_TASK_STATE_PENDING_APPROVAL {
		t.Fatalf("exhausted envelope task state=%v err=%v verdict=%+v", second.GetState(), err, second.GetPolicyVerdict())
	}
}

func TestLeasePreemptionAndStaleFencingToken(t *testing.T) {
	h := newHarness(t)
	sid := h.checkin(t, "implant-1", "machine-1", []string{"127.0.0.1"})

	aiLease, err := h.eng.AcquireLease(h.ctx, sid, pb.LeaseMode_LEASE_MODE_EXCLUSIVE_MUTATE,
		10*time.Minute, pb.LeasePhase_LEASE_PHASE_THINKING, LeaseActor{ID: "ai-1", Kind: "AI_AGENT", Priority: 3})
	if err != nil {
		t.Fatalf("AI acquire: %v", err)
	}
	aiToken := aiLease.GetFencingToken()
	if aiToken == 0 {
		t.Fatal("lease has zero fencing token")
	}
	queued, err := h.eng.Create(h.ctx, CreateInput{
		SessionID: sid, CapabilityID: "linux.whoami", ParamsJSON: []byte(`{}`),
		IdempotencyKey: "idem-ai", TraceID: "trace-ai", ActorID: "ai-1",
		ActorKind: pb.ActorKind_ACTOR_KIND_AI_AGENT, FencingToken: aiToken,
	})
	if err != nil || queued.GetState() != pb.TaskState_TASK_STATE_QUEUED {
		t.Fatalf("AI task under lease state=%v err=%v", queued.GetState(), err)
	}
	// Human claim (priority 1) preempts AI priority 3, bumps fencing token and
	// cancels the AI's un-dispatched task.
	humanLease, err := h.eng.AcquireLease(h.ctx, sid, pb.LeaseMode_LEASE_MODE_EXCLUSIVE_MUTATE,
		10*time.Minute, pb.LeasePhase_LEASE_PHASE_HUMAN_CLAIM, LeaseActor{ID: "alice", Kind: "HUMAN", Priority: 1})
	if err != nil {
		t.Fatalf("human preempt: %v", err)
	}
	if humanLease.GetFencingToken() <= aiToken || humanLease.GetHolderId() != "alice" {
		t.Fatalf("human lease = %+v", humanLease)
	}
	preempted, err := h.eng.GetTask(h.ctx, queued.GetTaskId())
	if err != nil || preempted.GetState() != pb.TaskState_TASK_STATE_CANCELLED_PREEMPTED {
		t.Fatalf("AI queued task state=%v err=%v", preempted.GetState(), err)
	}
	_, err = h.eng.Create(h.ctx, CreateInput{
		SessionID: sid, CapabilityID: "linux.whoami", ParamsJSON: []byte(`{}`),
		IdempotencyKey: "idem-stale", TraceID: "trace-stale", ActorID: "ai-1",
		ActorKind: pb.ActorKind_ACTOR_KIND_AI_AGENT, FencingToken: aiToken,
	})
	if err == nil || !errorsIs(err, ErrStaleFencingToken) {
		t.Fatalf("stale fencing token submit error = %v", err)
	}
	humanTask, err := h.eng.Create(h.ctx, CreateInput{
		SessionID: sid, CapabilityID: "linux.whoami", ParamsJSON: []byte(`{}`),
		IdempotencyKey: "idem-human", TraceID: "trace-human", ActorID: "alice",
		FencingToken: humanLease.GetFencingToken(),
	})
	if err != nil || humanTask.GetState() != pb.TaskState_TASK_STATE_QUEUED {
		t.Fatalf("human task state=%v err=%v", humanTask.GetState(), err)
	}
	if _, err := h.eng.ReleaseLease(h.ctx, sid, aiToken, "alice"); !errorsIs(err, ErrStaleFencingToken) {
		t.Fatalf("release with stale token error = %v", err)
	}
	released, err := h.eng.ReleaseLease(h.ctx, sid, humanLease.GetFencingToken(), "alice")
	if err != nil || released.GetLockMode() != pb.LeaseMode_LEASE_MODE_FREE {
		t.Fatalf("release = %+v err=%v", released, err)
	}
}

func TestCancelCompletedAfterCancelAndProbe(t *testing.T) {
	h := newHarness(t)
	sid := h.checkin(t, "implant-1", "machine-1", []string{"127.0.0.1"})

	// Local cancellation before dispatch.
	queued, err := h.eng.Create(h.ctx, CreateInput{
		SessionID: sid, CapabilityID: "linux.whoami", ParamsJSON: []byte(`{}`),
		IdempotencyKey: "idem-cancel-local", TraceID: "trace-cancel-local", ActorID: "alice",
	})
	if err != nil {
		t.Fatal(err)
	}
	cancelled, err := h.eng.CancelTask(h.ctx, queued.GetTaskId(), "withdraw", "alice")
	if err != nil || cancelled.GetState() != pb.TaskState_TASK_STATE_CANCELLED_LOCAL {
		t.Fatalf("local cancel state=%v err=%v", cancelled.GetState(), err)
	}

	// Dispatch then cancel: state CANCEL_REQUESTED, then a racing result must
	// converge to COMPLETED_AFTER_CANCEL rather than being discarded.
	running, err := h.eng.Create(h.ctx, CreateInput{
		SessionID: sid, CapabilityID: "linux.whoami", ParamsJSON: []byte(`{}`),
		IdempotencyKey: "idem-cancel-race", TraceID: "trace-cancel-race", ActorID: "alice",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.eng.DispatchForSession(h.ctx, sid); err != nil {
		t.Fatal(err)
	}
	cancelling, err := h.eng.CancelTask(h.ctx, running.GetTaskId(), "too late", "alice")
	if err != nil || cancelling.GetState() != pb.TaskState_TASK_STATE_CANCEL_REQUESTED {
		t.Fatalf("cancel dispatched state=%v err=%v", cancelling.GetState(), err)
	}
	var outboxCount int
	if err := h.store.DB().QueryRow(`SELECT COUNT(1) FROM control_outbox WHERE task_id = ? AND kind = 'CANCEL_TASK'`,
		running.GetTaskId()).Scan(&outboxCount); err != nil || outboxCount != 1 {
		t.Fatalf("cancel control_outbox count=%d err=%v", outboxCount, err)
	}
	if err := h.eng.HandleResults(h.ctx, sid, []*pb.TaskResult{{
		TaskId: running.GetTaskId(), ErrorCode: pb.SemanticErrorCode_SEMANTIC_ERROR_CODE_OK,
		Payload: []byte("late-result"), PayloadType: "cyberstrike.v1.WhoamiResult",
	}}); err != nil {
		t.Fatal(err)
	}
	final, err := h.eng.GetTask(h.ctx, running.GetTaskId())
	if err != nil || final.GetState() != pb.TaskState_TASK_STATE_COMPLETED_AFTER_CANCEL {
		t.Fatalf("completed-after-cancel state=%v err=%v", final.GetState(), err)
	}

	// Target-confirmed cancellation.
	cancelTarget, err := h.eng.Create(h.ctx, CreateInput{
		SessionID: sid, CapabilityID: "linux.hostname", ParamsJSON: []byte(`{}`),
		IdempotencyKey: "idem-cancel-target", TraceID: "trace-cancel-target", ActorID: "alice",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.eng.DispatchForSession(h.ctx, sid); err != nil {
		t.Fatal(err)
	}
	if _, err := h.eng.CancelTask(h.ctx, cancelTarget.GetTaskId(), "stop", "alice"); err != nil {
		t.Fatal(err)
	}
	if err := h.eng.HandleTaskCancelled(h.ctx, sid, &pb.TaskCancelled{TaskId: cancelTarget.GetTaskId(), Cancelled: true}); err != nil {
		t.Fatal(err)
	}
	gotTarget, _ := h.eng.GetTask(h.ctx, cancelTarget.GetTaskId())
	if gotTarget.GetState() != pb.TaskState_TASK_STATE_CANCELLED_ON_TARGET {
		t.Fatalf("cancelled-on-target state=%v", gotTarget.GetState())
	}

	// Probe overdue: DISPATCHED AT_MOST_ONCE -> PROBING_TARGET + P0 probe;
	// NOT_RECEIVED converges to UNCERTAIN_MANUAL_CHECK (never blind retry).
	probeTask, err := h.eng.Create(h.ctx, CreateInput{
		SessionID: sid, CapabilityID: "linux.bof", ParamsJSON: []byte(`{"path":"/tmp/x.o"}`),
		IdempotencyKey: "idem-probe", TraceID: "trace-probe", ActorID: "alice", Force: true,
	})
	if err != nil || probeTask.GetState() != pb.TaskState_TASK_STATE_QUEUED {
		t.Fatalf("probe task state=%v err=%v verdict=%+v", probeTask.GetState(), err, probeTask.GetPolicyVerdict())
	}
	if _, err := h.eng.DispatchForSession(h.ctx, sid); err != nil {
		t.Fatal(err)
	}
	future := time.Now().UTC().Add(10 * time.Minute)
	if err := h.eng.ProbeOverdue(h.ctx, sid, future); err != nil {
		t.Fatal(err)
	}
	probing, _ := h.eng.GetTask(h.ctx, probeTask.GetTaskId())
	if probing.GetState() != pb.TaskState_TASK_STATE_PROBING_TARGET {
		t.Fatalf("probe state=%v", probing.GetState())
	}
	var probes int
	_ = h.store.DB().QueryRow(`SELECT COUNT(1) FROM control_outbox WHERE task_id = ? AND kind = 'PROBE_TASK_STATE'`,
		probeTask.GetTaskId()).Scan(&probes)
	if probes != 1 {
		t.Fatalf("probe control count=%d", probes)
	}
	if err := h.eng.HandleTaskStateReply(h.ctx, sid, &pb.TaskStateReply{
		TaskId: probeTask.GetTaskId(), State: pb.TargetTaskState_TARGET_TASK_STATE_NOT_RECEIVED,
	}); err != nil {
		t.Fatal(err)
	}
	uncertain, _ := h.eng.GetTask(h.ctx, probeTask.GetTaskId())
	if uncertain.GetState() != pb.TaskState_TASK_STATE_UNCERTAIN_MANUAL_CHECK {
		t.Fatalf("probe result state=%v", uncertain.GetState())
	}
}

func errorsIs(err, target error) bool {
	for err != nil {
		if err == target {
			return true
		}
		unwrapper, ok := err.(interface{ Unwrap() error })
		if !ok {
			return false
		}
		err = unwrapper.Unwrap()
	}
	return false
}

func TestCancelSessionTasksCascadeAcrossSessions(t *testing.T) {
	h := newHarness(t)
	rootSID := h.checkin(t, "implant-root", "machine-root", []string{"127.0.0.1"})
	childSID := h.checkin(t, "implant-child", "machine-child", []string{"127.0.0.1"})
	otherSID := h.checkin(t, "implant-other", "machine-other", []string{"127.0.0.1"})

	mk := func(sid, key string) *pb.Task {
		t.Helper()
		tk, err := h.eng.Create(h.ctx, CreateInput{
			SessionID: sid, CapabilityID: "linux.whoami", ParamsJSON: []byte(`{}`),
			IdempotencyKey: key, TraceID: "trace-" + key, ActorID: "alice",
		})
		if err != nil {
			t.Fatalf("create %s: %v", key, err)
		}
		return tk
	}
	rootQueued := mk(rootSID, "idem-root-q")
	childActive := mk(childSID, "idem-child-active")
	if _, err := h.eng.DispatchForSession(h.ctx, childSID); err != nil {
		t.Fatalf("dispatch child: %v", err)
	}
	dispatched, err := h.eng.GetTask(h.ctx, childActive.GetTaskId())
	if err != nil || dispatched.GetState() != pb.TaskState_TASK_STATE_DISPATCHED {
		t.Fatalf("child active task state=%v err=%v, want DISPATCHED", dispatched.GetState(), err)
	}
	childQueued := mk(childSID, "idem-child-queued")
	otherTask := mk(otherSID, "idem-other")

	cancelled, err := h.eng.CancelSessionTasks(h.ctx, []string{rootSID, childSID}, "cascade test", "alice")
	if err != nil {
		t.Fatalf("CancelSessionTasks: %v", err)
	}
	if len(cancelled) != 3 {
		t.Fatalf("cancelled %d tasks, want 3: %+v", len(cancelled), cancelled)
	}
	wantStates := map[string]pb.TaskState{
		rootQueued.GetTaskId():  pb.TaskState_TASK_STATE_CANCELLED_LOCAL,
		childQueued.GetTaskId(): pb.TaskState_TASK_STATE_CANCELLED_LOCAL,
		childActive.GetTaskId(): pb.TaskState_TASK_STATE_CANCEL_REQUESTED,
	}
	for taskID, want := range wantStates {
		got, err := h.eng.GetTask(h.ctx, taskID)
		if err != nil || got.GetState() != want {
			t.Fatalf("task %s state=%v err=%v, want %v", taskID, got.GetState(), err, want)
		}
	}
	var cancelOutbox int
	if err := h.store.DB().QueryRow(`SELECT COUNT(1) FROM control_outbox WHERE task_id = ? AND kind = 'CANCEL_TASK'`,
		childActive.GetTaskId()).Scan(&cancelOutbox); err != nil || cancelOutbox != 1 {
		t.Fatalf("control_outbox CANCEL_TASK rows = %d, err=%v", cancelOutbox, err)
	}
	unchanged, err := h.eng.GetTask(h.ctx, otherTask.GetTaskId())
	if err != nil || unchanged.GetState() != pb.TaskState_TASK_STATE_QUEUED {
		t.Fatalf("out-of-subtree task changed: state=%v err=%v", unchanged.GetState(), err)
	}
}
