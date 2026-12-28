package task

import (
	"testing"
	"time"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

func markSessionOffline(t *testing.T, h *harness, sessionID string, at time.Time) {
	t.Helper()
	if _, err := h.store.DB().Exec(`
UPDATE sessions SET state = 'SUSPENDED_OFFLINE', offline_since = ?, lost_at = 0 WHERE session_id = ?`,
		at.UnixMilli(), sessionID); err != nil {
		t.Fatalf("mark session offline: %v", err)
	}
}

func TestTouchSessionResumeAndLostConvergence(t *testing.T) {
	h := newHarness(t)
	clock := time.Now().UTC()
	h.eng.now = func() time.Time { return clock }
	sid := h.checkin(t, "implant-lifecycle", "machine-lifecycle", []string{"127.0.0.1"})

	inFlight, err := h.eng.Create(h.ctx, CreateInput{
		SessionID: sid, CapabilityID: "linux.upload",
		ParamsJSON:     []byte(`{"path":"/tmp/lifecycle.bin","data_base64":"aGk="}`),
		IdempotencyKey: "lifecycle-inflight", TraceID: "trace-lifecycle-inflight",
		ActorID: "alice", Force: true,
	})
	if err != nil || inFlight.GetState() != pb.TaskState_TASK_STATE_QUEUED {
		t.Fatalf("create in-flight task state=%v err=%v", inFlight.GetState(), err)
	}
	if _, err := h.eng.DispatchForSession(h.ctx, sid); err != nil {
		t.Fatalf("dispatch in-flight: %v", err)
	}
	queued, err := h.eng.Create(h.ctx, CreateInput{
		SessionID: sid, CapabilityID: "linux.whoami", ParamsJSON: []byte(`{}`),
		IdempotencyKey: "lifecycle-queued", TraceID: "trace-lifecycle-queued", ActorID: "alice",
	})
	if err != nil || queued.GetState() != pb.TaskState_TASK_STATE_QUEUED {
		t.Fatalf("create queued task state=%v err=%v", queued.GetState(), err)
	}

	markSessionOffline(t, h, sid, clock)
	offlineDispatches, err := h.eng.DispatchForSession(h.ctx, sid)
	if err != nil || len(offlineDispatches) != 0 {
		t.Fatalf("offline dispatch count=%d err=%v", len(offlineDispatches), err)
	}

	clock = clock.Add(time.Second)
	resumed, err := h.eng.TouchSession(h.ctx, sid, clock)
	if err != nil {
		t.Fatalf("touch session: %v", err)
	}
	if !resumed.Resumed || resumed.PreviouslyLost || resumed.ProbesEnqueued != 1 {
		t.Fatalf("unexpected resume result: %+v", resumed)
	}
	gotInFlight, _ := h.eng.GetTask(h.ctx, inFlight.GetTaskId())
	if gotInFlight.GetState() != pb.TaskState_TASK_STATE_PROBING_TARGET {
		t.Fatalf("resumed in-flight state=%v", gotInFlight.GetState())
	}
	var probeRows int
	if err := h.store.DB().QueryRow(`
SELECT COUNT(1) FROM control_outbox WHERE session_id = ? AND task_id = ? AND kind = 'PROBE_TASK_STATE' AND sent_at = 0`,
		sid, inFlight.GetTaskId()).Scan(&probeRows); err != nil || probeRows != 1 {
		t.Fatalf("resume probe rows=%d err=%v", probeRows, err)
	}
	var resumedEvents int
	if err := h.store.DB().QueryRow(`SELECT COUNT(1) FROM outbox WHERE topic = 'session.resumed' AND aggregate_id = ?`, sid).
		Scan(&resumedEvents); err != nil || resumedEvents != 1 {
		t.Fatalf("session.resumed events=%d err=%v", resumedEvents, err)
	}

	dispatches, err := h.eng.DispatchForSession(h.ctx, sid)
	if err != nil || len(dispatches) != 1 || dispatches[0].GetTaskId() != queued.GetTaskId() {
		t.Fatalf("post-resume dispatch = %+v err=%v", dispatches, err)
	}
	delayed, err := h.eng.Create(h.ctx, CreateInput{
		SessionID: sid, CapabilityID: "linux.hostname", ParamsJSON: []byte(`{}`),
		IdempotencyKey: "lifecycle-delayed", TraceID: "trace-lifecycle-delayed", ActorID: "alice",
	})
	if err != nil {
		t.Fatalf("create delayed task: %v", err)
	}

	markSessionOffline(t, h, sid, clock)
	lost, err := h.eng.ConvergeLostSession(h.ctx, sid, clock.Add(time.Second))
	if err != nil {
		t.Fatalf("converge lost: %v", err)
	}
	if !lost.Converged || lost.UncertainTasks != 2 || lost.CancelledTasks != 1 {
		t.Fatalf("unexpected lost convergence: %+v", lost)
	}
	for _, id := range []string{inFlight.GetTaskId(), queued.GetTaskId()} {
		tk, _ := h.eng.GetTask(h.ctx, id)
		if tk.GetState() != pb.TaskState_TASK_STATE_UNCERTAIN_SESSION_LOST {
			t.Fatalf("task %s state=%v, want UNCERTAIN_SESSION_LOST", id, tk.GetState())
		}
	}
	gotDelayed, _ := h.eng.GetTask(h.ctx, delayed.GetTaskId())
	if gotDelayed.GetState() != pb.TaskState_TASK_STATE_CANCELLED_LOCAL {
		t.Fatalf("never-dispatched lost task state=%v", gotDelayed.GetState())
	}
	if err := h.eng.HandleResults(h.ctx, sid, []*pb.TaskResult{{
		TaskId: inFlight.GetTaskId(), ErrorCode: pb.SemanticErrorCode_SEMANTIC_ERROR_CODE_OK, Payload: []byte("late"),
	}}); err != nil {
		t.Fatalf("late result: %v", err)
	}
	afterLate, _ := h.eng.GetTask(h.ctx, inFlight.GetTaskId())
	if afterLate.GetState() != pb.TaskState_TASK_STATE_UNCERTAIN_SESSION_LOST {
		t.Fatalf("late result changed lost terminal state to %v", afterLate.GetState())
	}
	resumedAfterLoss, err := h.eng.TouchSession(h.ctx, sid, clock.Add(2*time.Second))
	if err != nil {
		t.Fatalf("resume after loss: %v", err)
	}
	if !resumedAfterLoss.Resumed || !resumedAfterLoss.PreviouslyLost || resumedAfterLoss.ProbesEnqueued != 0 {
		t.Fatalf("unexpected resume-after-loss result: %+v", resumedAfterLoss)
	}
	stillLost, _ := h.eng.GetTask(h.ctx, inFlight.GetTaskId())
	if stillLost.GetState() != pb.TaskState_TASK_STATE_UNCERTAIN_SESSION_LOST {
		t.Fatalf("resume resurrected lost task state=%v", stillLost.GetState())
	}
}

func TestConvergeLostSessionReclaimsLeaseAndCancelsApproval(t *testing.T) {
	h := newHarness(t)
	clock := time.Now().UTC()
	h.eng.now = func() time.Time { return clock }
	sid := h.checkin(t, "implant-lease-loss", "machine-lease-loss", []string{"127.0.0.1"})

	pending, err := h.eng.Create(h.ctx, CreateInput{
		SessionID: sid, CapabilityID: "linux.upload",
		ParamsJSON:     []byte(`{"path":"/tmp/approval.bin","data_base64":"aGk="}`),
		IdempotencyKey: "lifecycle-approval", TraceID: "trace-lifecycle-approval", ActorID: "alice",
	})
	if err != nil || pending.GetState() != pb.TaskState_TASK_STATE_PENDING_APPROVAL {
		t.Fatalf("pending task state=%v err=%v", pending.GetState(), err)
	}
	lease, err := h.eng.AcquireLease(h.ctx, sid, pb.LeaseMode_LEASE_MODE_EXCLUSIVE_MUTATE,
		time.Hour, pb.LeasePhase_LEASE_PHASE_HUMAN_CLAIM,
		LeaseActor{ID: "alice", Kind: "HUMAN", Priority: 1})
	if err != nil {
		t.Fatalf("acquire lease: %v", err)
	}

	markSessionOffline(t, h, sid, clock)
	lost, err := h.eng.ConvergeLostSession(h.ctx, sid, clock)
	if err != nil {
		t.Fatalf("converge: %v", err)
	}
	if !lost.Converged || lost.CancelledTasks != 1 || !lost.LeaseReclaimed {
		t.Fatalf("lost result = %+v", lost)
	}
	gotPending, _ := h.eng.GetTask(h.ctx, pending.GetTaskId())
	if gotPending.GetState() != pb.TaskState_TASK_STATE_CANCELLED_LOCAL {
		t.Fatalf("pending state after loss = %v", gotPending.GetState())
	}
	var approvalState string
	if err := h.store.DB().QueryRow(`SELECT state FROM approvals WHERE task_id = ?`, pending.GetTaskId()).
		Scan(&approvalState); err != nil || approvalState != approvalCancelled {
		t.Fatalf("approval state=%q err=%v", approvalState, err)
	}
	var mode string
	var fencing int64
	if err := h.store.DB().QueryRow(`SELECT lock_mode, fencing_token FROM session_leases WHERE session_id = ?`, sid).
		Scan(&mode, &fencing); err != nil {
		t.Fatalf("lease row: %v", err)
	}
	if mode != "FREE" || uint64(fencing) <= lease.GetFencingToken() {
		t.Fatalf("lease after loss mode=%q fencing=%d old=%d", mode, fencing, lease.GetFencingToken())
	}
	var reclaimedEvents int
	if err := h.store.DB().QueryRow(`
SELECT COUNT(1) FROM outbox WHERE topic = 'lease.reclaimed' AND aggregate_id = ?`, sid).Scan(&reclaimedEvents); err != nil ||
		reclaimedEvents != 1 {
		t.Fatalf("lease.reclaimed events=%d err=%v", reclaimedEvents, err)
	}
	again, err := h.eng.ConvergeLostSession(h.ctx, sid, clock.Add(time.Minute))
	if err != nil || again.Converged {
		t.Fatalf("second converge = %+v err=%v", again, err)
	}
	if err := h.store.DB().QueryRow(`
SELECT COUNT(1) FROM outbox WHERE topic = 'lease.reclaimed' AND aggregate_id = ?`, sid).Scan(&reclaimedEvents); err != nil ||
		reclaimedEvents != 1 {
		t.Fatalf("duplicate lease.reclaimed events=%d err=%v", reclaimedEvents, err)
	}
}

func TestLeaseExpirySynchronousAndBackground(t *testing.T) {
	h := newHarness(t)
	clock := time.Now().UTC()
	h.eng.now = func() time.Time { return clock }
	sid := h.checkin(t, "implant-expiry", "machine-expiry", []string{"127.0.0.1"})
	alice := LeaseActor{ID: "alice", Kind: "HUMAN", Priority: 1}
	bob := LeaseActor{ID: "bob", Kind: "HUMAN", Priority: 1}

	first, err := h.eng.AcquireLease(h.ctx, sid, pb.LeaseMode_LEASE_MODE_EXCLUSIVE_MUTATE,
		time.Minute, pb.LeasePhase_LEASE_PHASE_HUMAN_CLAIM, alice)
	if err != nil {
		t.Fatalf("acquire alice: %v", err)
	}
	clock = clock.Add(2 * time.Minute)
	second, err := h.eng.AcquireLease(h.ctx, sid, pb.LeaseMode_LEASE_MODE_EXCLUSIVE_MUTATE,
		time.Minute, pb.LeasePhase_LEASE_PHASE_HUMAN_CLAIM, bob)
	if err != nil {
		t.Fatalf("acquire bob after expiry: %v", err)
	}
	if second.GetFencingToken() <= first.GetFencingToken() || second.GetHolderId() != "bob" {
		t.Fatalf("exclusive expiry did not advance fencing/holder: first=%d second=%d holder=%s",
			first.GetFencingToken(), second.GetFencingToken(), second.GetHolderId())
	}
	var expiredEvents int
	if err := h.store.DB().QueryRow(`
SELECT COUNT(1) FROM outbox WHERE topic = 'lease.expired' AND aggregate_id = ?`, sid).Scan(&expiredEvents); err != nil ||
		expiredEvents != 1 {
		t.Fatalf("exclusive expiry events=%d err=%v", expiredEvents, err)
	}

	clock = clock.Add(2 * time.Minute)
	expired, err := h.eng.ExpireLeases(h.ctx, clock)
	if err != nil || expired != 1 {
		t.Fatalf("background expire = %d err=%v", expired, err)
	}
	var mode string
	var fencing int64
	if err := h.store.DB().QueryRow(`SELECT lock_mode, fencing_token FROM session_leases WHERE session_id = ?`, sid).
		Scan(&mode, &fencing); err != nil {
		t.Fatal(err)
	}
	if mode != "FREE" || uint64(fencing) <= second.GetFencingToken() {
		t.Fatalf("expired exclusive mode=%q fencing=%d prior=%d", mode, fencing, second.GetFencingToken())
	}

	sharedAlice, err := h.eng.AcquireLease(h.ctx, sid, pb.LeaseMode_LEASE_MODE_SHARED_READ,
		time.Minute, pb.LeasePhase_LEASE_PHASE_IDLE, alice)
	if err != nil {
		t.Fatalf("shared alice: %v", err)
	}
	sharedBob, err := h.eng.AcquireLease(h.ctx, sid, pb.LeaseMode_LEASE_MODE_SHARED_READ,
		10*time.Minute, pb.LeasePhase_LEASE_PHASE_IDLE, bob)
	if err != nil {
		t.Fatalf("shared bob: %v", err)
	}
	if sharedBob.GetFencingToken() <= sharedAlice.GetFencingToken() {
		t.Fatalf("shared tokens not monotonic: alice=%d bob=%d",
			sharedAlice.GetFencingToken(), sharedBob.GetFencingToken())
	}
	clock = clock.Add(2 * time.Minute)
	expired, err = h.eng.ExpireLeases(h.ctx, clock)
	if err != nil || expired != 1 {
		t.Fatalf("partial shared expire = %d err=%v", expired, err)
	}
	leases, err := h.eng.ListLeases(h.ctx)
	if err != nil {
		t.Fatal(err)
	}
	var found *pb.SessionLease
	for _, l := range leases {
		if l.GetSessionId() == sid {
			found = l
		}
	}
	if found == nil || found.GetLockMode() != pb.LeaseMode_LEASE_MODE_SHARED_READ ||
		len(found.GetHolders()) != 1 || found.GetHolders()[0].GetHolderId() != "bob" {
		t.Fatalf("partial shared expiry result = %+v", found)
	}
	clock = clock.Add(9 * time.Minute)
	expired, err = h.eng.ExpireLeases(h.ctx, clock)
	if err != nil || expired != 1 {
		t.Fatalf("final shared expire = %d err=%v", expired, err)
	}
	if err := h.store.DB().QueryRow(`SELECT lock_mode FROM session_leases WHERE session_id = ?`, sid).Scan(&mode); err != nil || mode != "FREE" {
		t.Fatalf("shared final mode=%q err=%v", mode, err)
	}
	again, err := h.eng.ExpireLeases(h.ctx, clock)
	if err != nil || again != 0 {
		t.Fatalf("duplicate expire = %d err=%v", again, err)
	}
}

func TestExpireOverdueTasksOnlyForOnlineSessions(t *testing.T) {
	h := newHarness(t)
	clock := time.Now().UTC()
	h.eng.now = func() time.Time { return clock }
	onlineSID := h.checkin(t, "implant-ttl-online", "machine-ttl-online", []string{"127.0.0.1"})
	offlineSID := h.checkin(t, "implant-ttl-offline", "machine-ttl-offline", []string{"127.0.0.1"})

	queued, err := h.eng.Create(h.ctx, CreateInput{
		SessionID: onlineSID, CapabilityID: "linux.whoami", ParamsJSON: []byte(`{}`),
		IdempotencyKey: "ttl-online-queued", TraceID: "trace-ttl-online-queued", ActorID: "alice",
	})
	if err != nil {
		t.Fatal(err)
	}
	pending, err := h.eng.Create(h.ctx, CreateInput{
		SessionID: onlineSID, CapabilityID: "linux.upload",
		ParamsJSON:     []byte(`{"path":"/tmp/ttl.bin","data_base64":"aGk="}`),
		IdempotencyKey: "ttl-online-pending", TraceID: "trace-ttl-online-pending", ActorID: "alice",
	})
	if err != nil || pending.GetState() != pb.TaskState_TASK_STATE_PENDING_APPROVAL {
		t.Fatalf("pending state=%v err=%v", pending.GetState(), err)
	}
	offlineQueued, err := h.eng.Create(h.ctx, CreateInput{
		SessionID: offlineSID, CapabilityID: "linux.whoami", ParamsJSON: []byte(`{}`),
		IdempotencyKey: "ttl-offline-queued", TraceID: "trace-ttl-offline-queued", ActorID: "alice",
	})
	if err != nil {
		t.Fatal(err)
	}
	markSessionOffline(t, h, offlineSID, clock)

	clock = clock.Add(3 * time.Minute)
	expired, err := h.eng.ExpireOverdueTasks(h.ctx, clock)
	if err != nil || expired != 2 {
		t.Fatalf("expire overdue = %d err=%v", expired, err)
	}
	for _, id := range []string{queued.GetTaskId(), pending.GetTaskId()} {
		tk, _ := h.eng.GetTask(h.ctx, id)
		if tk.GetState() != pb.TaskState_TASK_STATE_EXPIRED_TTL {
			t.Fatalf("online task %s state=%v", id, tk.GetState())
		}
	}
	var approvalState string
	if err := h.store.DB().QueryRow(`SELECT state FROM approvals WHERE task_id = ?`, pending.GetTaskId()).
		Scan(&approvalState); err != nil || approvalState != approvalCancelled {
		t.Fatalf("expired approval state=%q err=%v", approvalState, err)
	}
	gotOffline, _ := h.eng.GetTask(h.ctx, offlineQueued.GetTaskId())
	if gotOffline.GetState() != pb.TaskState_TASK_STATE_QUEUED {
		t.Fatalf("offline queued task state=%v, want QUEUED", gotOffline.GetState())
	}
}

func TestProbeOverdueAllowsSlowPollWindow(t *testing.T) {
	h := newHarness(t)
	clock := time.Now().UTC()
	h.eng.now = func() time.Time { return clock }
	sid := h.checkin(t, "implant-slow-probe", "machine-slow-probe", []string{"127.0.0.1"})
	if _, err := h.store.DB().Exec(`UPDATE sessions SET sleep_sec = 30, jitter_pct = 0 WHERE session_id = ?`, sid); err != nil {
		t.Fatal(err)
	}
	tk, err := h.eng.Create(h.ctx, CreateInput{
		SessionID: sid, CapabilityID: "linux.bof", ParamsJSON: []byte(`{"path":"/tmp/slow.o"}`),
		IdempotencyKey: "slow-probe", TraceID: "trace-slow-probe", ActorID: "alice", Force: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.eng.DispatchForSession(h.ctx, sid); err != nil {
		t.Fatal(err)
	}
	probeAt := clock.Add(2*30*time.Second + 13*time.Second)
	if err := h.eng.ProbeOverdue(h.ctx, sid, probeAt); err != nil {
		t.Fatal(err)
	}
	probing, _ := h.eng.GetTask(h.ctx, tk.GetTaskId())
	if probing.GetState() != pb.TaskState_TASK_STATE_PROBING_TARGET {
		t.Fatalf("state after overdue=%v", probing.GetState())
	}
	if err := h.eng.ProbeOverdue(h.ctx, sid, probeAt.Add(61*time.Second)); err != nil {
		t.Fatal(err)
	}
	stillProbing, _ := h.eng.GetTask(h.ctx, tk.GetTaskId())
	if stillProbing.GetState() != pb.TaskState_TASK_STATE_PROBING_TARGET {
		t.Fatalf("slow poll window expired probe too early: %v", stillProbing.GetState())
	}
	if err := h.eng.ProbeOverdue(h.ctx, sid, probeAt.Add(2*time.Minute+time.Second)); err != nil {
		t.Fatal(err)
	}
	uncertain, _ := h.eng.GetTask(h.ctx, tk.GetTaskId())
	if uncertain.GetState() != pb.TaskState_TASK_STATE_UNCERTAIN_MANUAL_CHECK {
		t.Fatalf("state after probe timeout=%v", uncertain.GetState())
	}
}

func TestTaskDeadlineCoversLongSleepPollWindow(t *testing.T) {
	h := newHarness(t)
	clock := time.Now().UTC()
	h.eng.now = func() time.Time { return clock }
	sid := h.checkin(t, "implant-long-sleep", "machine-long-sleep", []string{"127.0.0.1"})
	if _, err := h.store.DB().Exec(`UPDATE sessions SET sleep_sec = 600, jitter_pct = 20 WHERE session_id = ?`, sid); err != nil {
		t.Fatal(err)
	}
	tk, err := h.eng.Create(h.ctx, CreateInput{
		SessionID: sid, CapabilityID: "linux.whoami", ParamsJSON: []byte(`{}`),
		IdempotencyKey: "long-sleep-deadline", TraceID: "trace-long-sleep-deadline", ActorID: "alice",
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := h.eng.GetTask(h.ctx, tk.GetTaskId())
	if err != nil {
		t.Fatal(err)
	}
	window := got.GetDeadline().AsTime().Sub(got.GetCreatedAt().AsTime())
	want := 2 * (600*time.Second + 600*time.Second*20/100)
	if window != want {
		t.Fatalf("task deadline window = %s, want %s (covers two worst-case polls)", window, want)
	}
}
