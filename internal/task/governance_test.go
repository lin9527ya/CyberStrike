package task

import (
	"encoding/json"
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

func TestSharedReadLeaseHoldersAndPreemption(t *testing.T) {
	h := newHarness(t)
	sid := h.checkin(t, "implant-1", "machine-1", []string{"127.0.0.1"})

	readerA := LeaseActor{ID: "ai-reader-a", Kind: "AI_AGENT", Priority: 3}
	readerB := LeaseActor{ID: "ai-reader-b", Kind: "AI_AGENT", Priority: 3}
	leaseA, err := h.eng.AcquireLease(h.ctx, sid, pb.LeaseMode_LEASE_MODE_SHARED_READ,
		10*time.Minute, pb.LeasePhase_LEASE_PHASE_IDLE, readerA)
	if err != nil {
		t.Fatalf("reader A acquire: %v", err)
	}
	leaseB, err := h.eng.AcquireLease(h.ctx, sid, pb.LeaseMode_LEASE_MODE_SHARED_READ,
		10*time.Minute, pb.LeasePhase_LEASE_PHASE_IDLE, readerB)
	if err != nil {
		t.Fatalf("reader B acquire: %v", err)
	}
	tokenA, tokenB := leaseA.GetFencingToken(), leaseB.GetFencingToken()
	if leaseA.GetLockMode() != pb.LeaseMode_LEASE_MODE_SHARED_READ || leaseA.GetHolderId() != readerA.ID {
		t.Fatalf("lease A response = %+v", leaseA)
	}
	if leaseB.GetHolderId() != readerB.ID || tokenB <= tokenA || len(leaseB.GetHolders()) != 2 {
		t.Fatalf("lease B response tokenA=%d leaseB=%+v", tokenA, leaseB)
	}
	// Re-acquiring by the same reader is a renewal: same token, both holders stay.
	renewedA, err := h.eng.AcquireLease(h.ctx, sid, pb.LeaseMode_LEASE_MODE_SHARED_READ,
		10*time.Minute, pb.LeasePhase_LEASE_PHASE_THINKING, readerA)
	if err != nil || renewedA.GetFencingToken() != tokenA || len(renewedA.GetHolders()) != 2 {
		t.Fatalf("reader A re-acquire: lease=%+v err=%v", renewedA, err)
	}

	// Both holders may submit read tasks using their own fencing tokens.
	createRead := func(actor LeaseActor, key string, token uint64) (*pb.Task, error) {
		return h.eng.Create(h.ctx, CreateInput{
			SessionID: sid, CapabilityID: "linux.whoami", ParamsJSON: []byte(`{}`),
			IdempotencyKey: key, TraceID: "trace-" + key, ActorID: actor.ID,
			ActorKind: pb.ActorKind_ACTOR_KIND_AI_AGENT, FencingToken: token,
		})
	}
	taskA, err := createRead(readerA, "shared-read-a", tokenA)
	if err != nil || taskA.GetState() != pb.TaskState_TASK_STATE_QUEUED {
		t.Fatalf("reader A read task: state=%v err=%v", taskA.GetState(), err)
	}
	taskB, err := createRead(readerB, "shared-read-b", tokenB)
	if err != nil || taskB.GetState() != pb.TaskState_TASK_STATE_QUEUED {
		t.Fatalf("reader B read task: state=%v err=%v", taskB.GetState(), err)
	}
	if _, err := createRead(readerA, "shared-read-no-token", 0); !errorsIs(err, ErrStaleFencingToken) {
		t.Fatalf("missing shared fencing token error = %v", err)
	}
	if _, err := createRead(readerA, "shared-read-wrong-token", tokenB); !errorsIs(err, ErrStaleFencingToken) {
		t.Fatalf("wrong shared fencing token error = %v", err)
	}
	stranger := LeaseActor{ID: "ai-stranger", Kind: "AI_AGENT", Priority: 3}
	if _, err := createRead(stranger, "shared-read-stranger", tokenA); !errorsIs(err, ErrLeaseHeld) {
		t.Fatalf("non-holder shared read error = %v", err)
	}

	// RenewLease uses the per-holder token and actor identity.
	renewed, err := h.eng.RenewLease(h.ctx, sid, tokenA, 10*time.Minute, readerA.ID)
	if err != nil || renewed.GetFencingToken() != tokenA || len(renewed.GetHolders()) != 2 {
		t.Fatalf("renew reader A: lease=%+v err=%v", renewed, err)
	}
	if _, err := h.eng.RenewLease(h.ctx, sid, tokenB, 10*time.Minute, readerA.ID); !errorsIs(err, ErrStaleFencingToken) {
		t.Fatalf("cross-holder renew error = %v", err)
	}

	// Releasing reader A leaves reader B active and invalidates A's token.
	afterA, err := h.eng.ReleaseLease(h.ctx, sid, tokenA, readerA.ID)
	if err != nil || afterA.GetLockMode() != pb.LeaseMode_LEASE_MODE_SHARED_READ || len(afterA.GetHolders()) != 1 {
		t.Fatalf("release reader A: lease=%+v err=%v", afterA, err)
	}
	if _, err := createRead(readerA, "shared-read-after-release", tokenA); !errorsIs(err, ErrLeaseHeld) {
		t.Fatalf("released reader task error = %v", err)
	}
	if _, err := h.eng.ReleaseLease(h.ctx, sid, tokenA, readerA.ID); !errorsIs(err, ErrStaleFencingToken) {
		t.Fatalf("double release error = %v", err)
	}
	if tk, err := h.eng.Create(h.ctx, CreateInput{
		SessionID: sid, CapabilityID: "linux.hostname", ParamsJSON: []byte(`{}`),
		IdempotencyKey: "shared-read-b-still-active", TraceID: "trace-b-active", ActorID: readerB.ID,
		ActorKind: pb.ActorKind_ACTOR_KIND_AI_AGENT, FencingToken: tokenB,
	}); err != nil || tk.GetState() != pb.TaskState_TASK_STATE_QUEUED {
		t.Fatalf("remaining reader B task: state=%v err=%v", tk.GetState(), err)
	}

	// A same-priority actor cannot acquire exclusive while shared readers remain.
	if _, err := h.eng.AcquireLease(h.ctx, sid, pb.LeaseMode_LEASE_MODE_EXCLUSIVE_MUTATE,
		5*time.Minute, pb.LeasePhase_LEASE_PHASE_THINKING,
		LeaseActor{ID: "ai-writer", Kind: "AI_AGENT", Priority: 3}); !errorsIs(err, ErrLeaseHeld) {
		t.Fatalf("same-priority exclusive acquire error = %v", err)
	}

	// Human priority 1 preempts the remaining shared reader, increments the
	// session fencing counter, clears all holders and cancels B's queued task.
	humanLease, err := h.eng.AcquireLease(h.ctx, sid, pb.LeaseMode_LEASE_MODE_EXCLUSIVE_MUTATE,
		10*time.Minute, pb.LeasePhase_LEASE_PHASE_HUMAN_CLAIM,
		LeaseActor{ID: "alice", Kind: "HUMAN", Priority: 1})
	if err != nil {
		t.Fatalf("human exclusive preempt: %v", err)
	}
	if humanLease.GetLockMode() != pb.LeaseMode_LEASE_MODE_EXCLUSIVE_MUTATE ||
		humanLease.GetHolderId() != "alice" || len(humanLease.GetHolders()) != 0 ||
		humanLease.GetFencingToken() <= tokenB {
		t.Fatalf("human preempt lease = %+v (tokenB=%d)", humanLease, tokenB)
	}
	if tk, err := h.eng.GetTask(h.ctx, taskB.GetTaskId()); err != nil ||
		tk.GetState() != pb.TaskState_TASK_STATE_CANCELLED_PREEMPTED {
		t.Fatalf("preempted reader task state=%v err=%v", tk.GetState(), err)
	}
	var eventCount int
	if err := h.store.DB().QueryRow(`SELECT COUNT(1) FROM outbox WHERE topic = 'lease.preempted'`).Scan(&eventCount); err != nil || eventCount != 1 {
		t.Fatalf("lease.preempted outbox count=%d err=%v", eventCount, err)
	}
	if _, err := h.eng.RenewLease(h.ctx, sid, tokenB, time.Minute, readerB.ID); !errorsIs(err, ErrStaleFencingToken) {
		t.Fatalf("preempted reader renew error = %v", err)
	}
	released, err := h.eng.ReleaseLease(h.ctx, sid, humanLease.GetFencingToken(), "alice")
	if err != nil || released.GetLockMode() != pb.LeaseMode_LEASE_MODE_FREE || len(released.GetHolders()) != 0 {
		t.Fatalf("release human exclusive: lease=%+v err=%v", released, err)
	}
	// After FREE, a read task no longer needs a lease token.
	if tk, err := h.eng.Create(h.ctx, CreateInput{
		SessionID: sid, CapabilityID: "linux.whoami", ParamsJSON: []byte(`{}`),
		IdempotencyKey: "shared-read-after-free", TraceID: "trace-after-free", ActorID: "alice",
	}); err != nil || tk.GetState() != pb.TaskState_TASK_STATE_QUEUED {
		t.Fatalf("task after lease free: state=%v err=%v", tk.GetState(), err)
	}
	_ = taskA
}

func TestM84HighNoiseCapabilitiesGovernanceAndCleanup(t *testing.T) {
	h := newHarness(t)
	sid := h.checkin(t, "implant-m8-governance", "machine-m8-governance", []string{"127.0.0.1"})

	cases := []struct {
		capability string
		params     string
	}{
		{"linux.token_enum", `{}`},
		{"linux.cred_collect", `{"path":"/etc/hostname","max_bytes":1024}`},
		{"linux.persist_install", `{"mechanism":"file","name":"cs-test","path":"/tmp/cs-governance-test","command":"echo hi"}`},
		{"linux.inject", `{"pid":123,"shellcode_base64":"ww=="}`},
	}
	for i, tc := range cases {
		created, err := h.eng.Create(h.ctx, CreateInput{
			SessionID: sid, CapabilityID: tc.capability, ParamsJSON: []byte(tc.params),
			IdempotencyKey: "idem-m8-hum-" + tc.capability, TraceID: "trace-m8-" + tc.capability, ActorID: "alice",
		})
		if err != nil {
			t.Fatalf("%s human create: %v", tc.capability, err)
		}
		if created.GetState() != pb.TaskState_TASK_STATE_PENDING_APPROVAL || created.GetApprovalId() == "" {
			t.Fatalf("%s state=%v approval=%q verdict=%+v", tc.capability, created.GetState(), created.GetApprovalId(), created.GetPolicyVerdict())
		}
		if got := created.GetPolicyVerdict().GetMatchedRuleId(); got != "opsec.noise.high_hitl" {
			t.Fatalf("%s matched rule = %q, want opsec.noise.high_hitl", tc.capability, got)
		}
		aiRejected, err := h.eng.Create(h.ctx, CreateInput{
			SessionID: sid, CapabilityID: tc.capability, ParamsJSON: []byte(tc.params),
			IdempotencyKey: "idem-m8-ai-" + tc.capability, TraceID: "trace-m8-ai-" + tc.capability,
			ActorID: "ai-agent", ActorKind: pb.ActorKind_ACTOR_KIND_AI_AGENT,
		})
		if err != nil {
			t.Fatalf("%s AI create: %v", tc.capability, err)
		}
		if aiRejected.GetState() != pb.TaskState_TASK_STATE_REJECTED_POLICY {
			t.Fatalf("%s AI state = %v, want REJECTED_POLICY", tc.capability, aiRejected.GetState())
		}
		if got := aiRejected.GetPolicyVerdict().GetMatchedRuleId(); got != "opsec.ai.not_allowed" {
			t.Fatalf("%s AI rule = %q, want opsec.ai.not_allowed", tc.capability, got)
		}
		if aiRejected.GetApprovalId() != "" {
			t.Fatalf("%s AI rejected task unexpectedly opened an approval", tc.capability)
		}
		approved, err := h.eng.DecideApproval(h.ctx, created.GetTaskId(), true, "alice", "m8 reviewed")
		if err != nil {
			t.Fatalf("%s approve: %v", tc.capability, err)
		}
		if approved.GetState() != pb.TaskState_TASK_STATE_QUEUED {
			t.Fatalf("%s approved state = %v, want QUEUED", tc.capability, approved.GetState())
		}
		_ = i
	}

	// Envelope covers a high-noise capability without an approval prompt for a
	// human actor; the AI actor remains hard-denied by opsec.ai.not_allowed.
	// Use a fresh harness so velocity counters from the matrix loop do not
	// interfere with this single enveloped submission.
	hEnv := newHarness(t)
	sidEnv := hEnv.checkin(t, "implant-m8-env", "machine-m8-env", []string{"127.0.0.1"})
	now := time.Now().UTC().UnixMilli()
	if _, err := hEnv.store.DB().Exec(`
INSERT INTO envelopes (envelope_id, issued_by, vrf_id, capability_ids_json, intent_tags_json,
  max_noise_tier, risk_budget, risk_spent, roe_version, policy_version, status, issued_at, expires_at)
VALUES ('env-m8', 'alice', 'vrf-1', '["linux.cred_collect"]', '[]', 3, 40, 0, ?, ?, 'ACTIVE', ?, ?)`,
		hEnv.eng.Policy().RoeVersion(), hEnv.eng.Policy().PolicyVersion(), now, now+3600_000); err != nil {
		t.Fatal(err)
	}
	envTask, err := hEnv.eng.Create(hEnv.ctx, CreateInput{
		SessionID: sidEnv, CapabilityID: "linux.cred_collect",
		ParamsJSON:     []byte(`{"path":"/etc/hostname","max_bytes":1024}`),
		IdempotencyKey: "idem-m8-env", TraceID: "trace-m8-env", ActorID: "alice", EnvelopeID: "env-m8",
	})
	if err != nil || envTask.GetState() != pb.TaskState_TASK_STATE_QUEUED {
		t.Fatalf("enveloped M8 task state=%v err=%v verdict=%+v", envTask.GetState(), err, envTask.GetPolicyVerdict())
	}
	aiEnvTask, err := hEnv.eng.Create(hEnv.ctx, CreateInput{
		SessionID: sidEnv, CapabilityID: "linux.cred_collect",
		ParamsJSON:     []byte(`{"path":"/etc/hostname","max_bytes":1024}`),
		IdempotencyKey: "idem-m8-ai-env", TraceID: "trace-m8-ai-env", ActorID: "ai-agent",
		ActorKind: pb.ActorKind_ACTOR_KIND_AI_AGENT, EnvelopeID: "env-m8",
	})
	if err != nil {
		t.Fatalf("AI enveloped create: %v", err)
	}
	if aiEnvTask.GetState() != pb.TaskState_TASK_STATE_REJECTED_POLICY ||
		aiEnvTask.GetPolicyVerdict().GetMatchedRuleId() != "opsec.ai.not_allowed" {
		t.Fatalf("AI enveloped M8 task state=%v rule=%q", aiEnvTask.GetState(), aiEnvTask.GetPolicyVerdict().GetMatchedRuleId())
	}

	// Cleanup loop: persist_install success registers a PENDING_CLEANUP
	// footprint bound to linux.persist_remove; approved removal verifies it.
	hClean := newHarness(t)
	sidClean := hClean.checkin(t, "implant-m8-persist", "machine-m8-persist", []string{"127.0.0.1"})
	installParams := `{"mechanism":"file","name":"cs-unit","path":"/tmp/cs-unit-persist","command":"echo hi"}`
	installTask, err := hClean.eng.Create(hClean.ctx, CreateInput{
		SessionID: sidClean, CapabilityID: "linux.persist_install", ParamsJSON: []byte(installParams),
		IdempotencyKey: "idem-m8-install", TraceID: "trace-m8-install", ActorID: "alice",
	})
	if err != nil || installTask.GetState() != pb.TaskState_TASK_STATE_PENDING_APPROVAL {
		t.Fatalf("install create state=%v err=%v", installTask.GetState(), err)
	}
	if _, err := hClean.eng.DecideApproval(hClean.ctx, installTask.GetTaskId(), true, "alice", "approved"); err != nil {
		t.Fatalf("install approve: %v", err)
	}
	if _, err := hClean.eng.DispatchForSession(hClean.ctx, sidClean); err != nil {
		t.Fatalf("install dispatch: %v", err)
	}
	if err := hClean.eng.HandleResults(hClean.ctx, sidClean, []*pb.TaskResult{{
		TaskId: installTask.GetTaskId(), ErrorCode: pb.SemanticErrorCode_SEMANTIC_ERROR_CODE_OK,
	}}); err != nil {
		t.Fatalf("install result: %v", err)
	}
	var fpID, cleanupCap, cleanupJSON, fpStatus string
	if err := hClean.store.DB().QueryRow(`SELECT footprint_id, cleanup_capability_id, cleanup_params_json, status
FROM footprints WHERE task_id = ?`, installTask.GetTaskId()).Scan(&fpID, &cleanupCap, &cleanupJSON, &fpStatus); err != nil {
		t.Fatalf("load footprint: %v", err)
	}
	if cleanupCap != "linux.persist_remove" || fpStatus != "PENDING_CLEANUP" {
		t.Fatalf("footprint cleanup=%s status=%s", cleanupCap, fpStatus)
	}
	var cleanupMap map[string]string
	if err := json.Unmarshal([]byte(cleanupJSON), &cleanupMap); err != nil {
		t.Fatalf("cleanup json %q: %v", cleanupJSON, err)
	}
	if cleanupMap["name"] != "cs-unit" || cleanupMap["path"] != "/tmp/cs-unit-persist" {
		t.Fatalf("cleanup params = %v", cleanupMap)
	}

	removeTask, err := hClean.eng.Create(hClean.ctx, CreateInput{
		SessionID: sidClean, CapabilityID: "linux.persist_remove",
		ParamsJSON:     []byte(`{"name":"cs-unit","path":"/tmp/cs-unit-persist"}`),
		IdempotencyKey: "idem-m8-remove", TraceID: "trace-m8-remove", ActorID: "alice",
	})
	if err != nil || removeTask.GetState() != pb.TaskState_TASK_STATE_PENDING_APPROVAL {
		t.Fatalf("remove create state=%v err=%v", removeTask.GetState(), err)
	}
	if _, err := hClean.eng.DecideApproval(hClean.ctx, removeTask.GetTaskId(), true, "alice", "cleanup approved"); err != nil {
		t.Fatalf("remove approve: %v", err)
	}
	if _, err := hClean.eng.DispatchForSession(hClean.ctx, sidClean); err != nil {
		t.Fatalf("remove dispatch: %v", err)
	}
	if err := hClean.eng.HandleResults(hClean.ctx, sidClean, []*pb.TaskResult{{
		TaskId: removeTask.GetTaskId(), ErrorCode: pb.SemanticErrorCode_SEMANTIC_ERROR_CODE_OK,
	}}); err != nil {
		t.Fatalf("remove result: %v", err)
	}
	if err := hClean.store.DB().QueryRow(`SELECT status FROM footprints WHERE footprint_id = ?`, fpID).Scan(&fpStatus); err != nil {
		t.Fatalf("reload footprint: %v", err)
	}
	if fpStatus != "VERIFIED_CLEANED" {
		t.Fatalf("footprint status = %s, want VERIFIED_CLEANED", fpStatus)
	}
	var cleanedOutbox, approvalAudits int
	if err := hClean.store.DB().QueryRow(`SELECT COUNT(1) FROM outbox WHERE topic = 'footprint.cleaned'`).Scan(&cleanedOutbox); err != nil {
		t.Fatal(err)
	}
	if err := hClean.store.DB().QueryRow(`SELECT COUNT(1) FROM audit_ledger WHERE action = 'approval.approve'`).Scan(&approvalAudits); err != nil {
		t.Fatal(err)
	}
	if cleanedOutbox < 1 || approvalAudits < 2 {
		t.Fatalf("cleanedOutbox=%d approvalAudits=%d", cleanedOutbox, approvalAudits)
	}
}
