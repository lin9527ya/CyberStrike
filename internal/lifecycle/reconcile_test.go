package lifecycle

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/blob"
	"github.com/cyberstrike/cyberstrike/internal/store"
	"github.com/cyberstrike/cyberstrike/internal/task"
	"github.com/cyberstrike/cyberstrike/internal/worldmodel"
)

type lifecycleHarness struct {
	ctx   context.Context
	store *store.Store
	world *worldmodel.Service
	eng   *task.Engine
	rec   *Reconciler
	clock time.Time
}

func newLifecycleHarness(t *testing.T, cfg Config) *lifecycleHarness {
	t.Helper()
	ctx := context.Background()
	db, err := store.Open(filepath.Join(t.TempDir(), "lifecycle.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := store.Migrate(ctx, db); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	st := store.New(db)
	t.Cleanup(func() { _ = st.Close() })
	bs, err := blob.New(t.TempDir())
	if err != nil {
		t.Fatalf("blob: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Millisecond).UnixMilli()
	if _, err := db.ExecContext(ctx, `
INSERT INTO listeners (listener_id, name, kind, url, vrf_id, allowed_cidrs_json, status, created_at, updated_at)
VALUES ('listener-1', 'lab', 'HTTP', 'http://127.0.0.1:8080', 'vrf-1', '["127.0.0.0/8"]', 'ACTIVE', ?, ?)`,
		now, now); err != nil {
		t.Fatalf("insert listener: %v", err)
	}
	w := worldmodel.New(st)
	eng := task.New(st, w, bs)
	rec, err := New(st, eng, cfg, nil)
	if err != nil {
		t.Fatalf("reconciler: %v", err)
	}
	h := &lifecycleHarness{
		ctx: ctx, store: st, world: w, eng: eng, rec: rec,
		clock: time.Now().UTC().Truncate(time.Millisecond),
	}
	rec.now = func() time.Time { return h.clock }
	return h
}

func (h *lifecycleHarness) checkin(t *testing.T, implant, parent string, sleepSec int) string {
	t.Helper()
	sid, err := h.world.RegisterCheckin(h.ctx, worldmodel.CheckinInput{
		TraceID: "trace-" + implant, ListenerID: "listener-1", VRFID: "vrf-1",
		ImplantUUID: implant, ParentSessionID: parent,
		Report: &pb.CheckinReport{
			ImplantUuid: implant, Hostname: "host-" + implant, OsFamily: "linux",
			OsBuild: "test", Arch: "amd64", Username: "user", Uid: 1000,
			MachineId: "machine-" + implant, SleepSec: uint32(sleepSec), JitterPct: 0,
			IpAddresses: []string{"127.0.0.1"},
		},
		Now: h.clock,
	})
	if err != nil {
		t.Fatalf("checkin %s: %v", implant, err)
	}
	return sid
}

func (h *lifecycleHarness) outboxCount(t *testing.T, topic, aggregateID string) int {
	t.Helper()
	var n int
	if err := h.store.DB().QueryRowContext(h.ctx, `
SELECT COUNT(1) FROM outbox WHERE topic = ? AND aggregate_id = ?`, topic, aggregateID).Scan(&n); err != nil {
		t.Fatalf("outbox count %s/%s: %v", topic, aggregateID, err)
	}
	return n
}

func TestTickMarksParentAndChildrenOfflineAndRecoversWithoutFlicker(t *testing.T) {
	h := newLifecycleHarness(t, Config{
		Interval: time.Second, OfflineGrace: 10 * time.Second, LostGrace: 60 * time.Second,
	})
	parent := h.checkin(t, "implant-parent", "", 10)
	child := h.checkin(t, "implant-child", parent, 10)
	unrelated := h.checkin(t, "implant-unrelated", "", 100)

	h.clock = h.clock.Add(19 * time.Second)
	rep, err := h.rec.Tick(h.ctx)
	if err != nil {
		t.Fatalf("tick before threshold: %v", err)
	}
	if rep.SessionsOffline != 0 {
		t.Fatalf("offline threshold fired early: %+v", rep)
	}

	h.clock = h.clock.Add(2 * time.Second)
	rep, err = h.rec.Tick(h.ctx)
	if err != nil {
		t.Fatalf("tick at threshold: %v", err)
	}
	if rep.SessionsOffline != 2 {
		t.Fatalf("offline count=%d, want parent and child", rep.SessionsOffline)
	}
	for _, sid := range []string{parent, child} {
		var state string
		var offlineSince int64
		if err := h.store.DB().QueryRowContext(h.ctx, `
SELECT state, offline_since FROM sessions WHERE session_id = ?`, sid).Scan(&state, &offlineSince); err != nil {
			t.Fatal(err)
		}
		if state != "SUSPENDED_OFFLINE" || offlineSince != h.clock.UnixMilli() {
			t.Fatalf("session %s state=%q offline_since=%d want %d", sid, state, offlineSince, h.clock.UnixMilli())
		}
		if got := h.outboxCount(t, "session.offline", sid); got != 1 {
			t.Fatalf("session %s offline events=%d", sid, got)
		}
	}
	var unrelatedState string
	if err := h.store.DB().QueryRowContext(h.ctx, `SELECT state FROM sessions WHERE session_id = ?`, unrelated).
		Scan(&unrelatedState); err != nil || unrelatedState != "ONLINE" {
		t.Fatalf("unrelated session state=%q err=%v", unrelatedState, err)
	}

	rep, err = h.rec.Tick(h.ctx)
	if err != nil {
		t.Fatalf("idempotent tick: %v", err)
	}
	if rep.SessionsOffline != 0 || h.outboxCount(t, "session.offline", parent) != 1 {
		t.Fatalf("offline transitions were not idempotent: %+v", rep)
	}

	h.clock = h.clock.Add(time.Second)
	resumed, err := h.eng.TouchSession(h.ctx, child, h.clock)
	if err != nil {
		t.Fatalf("resume child: %v", err)
	}
	if !resumed.Resumed || resumed.PreviouslyLost {
		t.Fatalf("child resume result=%+v", resumed)
	}
	h.clock = h.clock.Add(time.Second)
	rep, err = h.rec.Tick(h.ctx)
	if err != nil {
		t.Fatalf("tick after child recovery: %v", err)
	}
	if rep.SessionsOffline != 0 {
		t.Fatalf("recovered child was cascaded offline again: %+v", rep)
	}
	var childState string
	if err := h.store.DB().QueryRowContext(h.ctx, `SELECT state FROM sessions WHERE session_id = ?`, child).
		Scan(&childState); err != nil || childState != "ONLINE" {
		t.Fatalf("recovered child state=%q err=%v", childState, err)
	}
}

func TestTickConvergesLostSessionTasksAndLeaseAtomically(t *testing.T) {
	h := newLifecycleHarness(t, Config{
		Interval: time.Second, OfflineGrace: 10 * time.Second, LostGrace: 60 * time.Second,
	})
	sid := h.checkin(t, "implant-lost", "", 10)
	inFlight, err := h.eng.Create(h.ctx, task.CreateInput{
		SessionID: sid, CapabilityID: "linux.upload",
		ParamsJSON:     []byte(`{"path":"/tmp/lost.bin","data_base64":"aGk="}`),
		IdempotencyKey: "lost-inflight", TraceID: "trace-lost-inflight", ActorID: "alice", Force: true,
	})
	if err != nil {
		t.Fatalf("create in-flight: %v", err)
	}
	if _, err := h.eng.DispatchForSession(h.ctx, sid); err != nil {
		t.Fatalf("dispatch in-flight: %v", err)
	}
	queued, err := h.eng.Create(h.ctx, task.CreateInput{
		SessionID: sid, CapabilityID: "linux.whoami", ParamsJSON: []byte(`{}`),
		IdempotencyKey: "lost-queued", TraceID: "trace-lost-queued", ActorID: "alice",
	})
	if err != nil {
		t.Fatalf("create queued: %v", err)
	}
	lease, err := h.eng.AcquireLease(h.ctx, sid, pb.LeaseMode_LEASE_MODE_EXCLUSIVE_MUTATE,
		time.Hour, pb.LeasePhase_LEASE_PHASE_HUMAN_CLAIM,
		task.LeaseActor{ID: "alice", Kind: "HUMAN", Priority: 1})
	if err != nil {
		t.Fatalf("acquire lease: %v", err)
	}

	h.clock = h.clock.Add(71 * time.Second)
	rep, err := h.rec.Tick(h.ctx)
	if err != nil {
		t.Fatalf("tick lost: %v", err)
	}
	if rep.SessionsOffline != 1 || rep.SessionsLost != 1 || rep.TasksCancelled != 1 ||
		rep.TasksUncertain != 1 || rep.LeasesReclaimed != 1 {
		t.Fatalf("lost report = %+v", rep)
	}
	gotInFlight, _ := h.eng.GetTask(h.ctx, inFlight.GetTaskId())
	if gotInFlight.GetState() != pb.TaskState_TASK_STATE_UNCERTAIN_SESSION_LOST {
		t.Fatalf("in-flight state=%v", gotInFlight.GetState())
	}
	gotQueued, _ := h.eng.GetTask(h.ctx, queued.GetTaskId())
	if gotQueued.GetState() != pb.TaskState_TASK_STATE_CANCELLED_LOCAL {
		t.Fatalf("queued state=%v", gotQueued.GetState())
	}
	var mode string
	var fencing, lostAt int64
	if err := h.store.DB().QueryRowContext(h.ctx, `
SELECT lock_mode, fencing_token FROM session_leases WHERE session_id = ?`, sid).Scan(&mode, &fencing); err != nil {
		t.Fatalf("lease query: %v", err)
	}
	if mode != "FREE" || uint64(fencing) <= lease.GetFencingToken() {
		t.Fatalf("lease after loss mode=%q fencing=%d old=%d", mode, fencing, lease.GetFencingToken())
	}
	if err := h.store.DB().QueryRowContext(h.ctx, `SELECT lost_at FROM sessions WHERE session_id = ?`, sid).Scan(&lostAt); err != nil ||
		lostAt != h.clock.UnixMilli() {
		t.Fatalf("lost_at=%d err=%v", lostAt, err)
	}
	if got := h.outboxCount(t, "session.lost", sid); got != 1 {
		t.Fatalf("session.lost events=%d", got)
	}
	if got := h.outboxCount(t, "lease.reclaimed", sid); got != 1 {
		t.Fatalf("lease.reclaimed events=%d", got)
	}

	rep, err = h.rec.Tick(h.ctx)
	if err != nil {
		t.Fatalf("second lost tick: %v", err)
	}
	if rep.SessionsLost != 0 || rep.LeasesReclaimed != 0 || h.outboxCount(t, "session.lost", sid) != 1 {
		t.Fatalf("lost convergence repeated: %+v", rep)
	}
}

func TestTickRunsBackgroundProbeWithoutPolling(t *testing.T) {
	h := newLifecycleHarness(t, Config{
		Interval: time.Second, OfflineGrace: 100 * time.Second, LostGrace: 200 * time.Second,
	})
	sid := h.checkin(t, "implant-probe-bg", "", 1)
	tk, err := h.eng.Create(h.ctx, task.CreateInput{
		SessionID: sid, CapabilityID: "linux.upload",
		ParamsJSON:     []byte(`{"path":"/tmp/bgprobe.bin","data_base64":"aGk="}`),
		IdempotencyKey: "bg-probe", TraceID: "trace-bg-probe", ActorID: "alice", Force: true,
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if _, err := h.eng.DispatchForSession(h.ctx, sid); err != nil {
		t.Fatalf("dispatch: %v", err)
	}
	h.clock = h.clock.Add(16 * time.Second)
	rep, err := h.rec.Tick(h.ctx)
	if err != nil {
		t.Fatalf("tick background probe: %v", err)
	}
	if rep.SessionsOffline != 0 {
		t.Fatalf("session went offline early: %+v", rep)
	}
	got, _ := h.eng.GetTask(h.ctx, tk.GetTaskId())
	if got.GetState() != pb.TaskState_TASK_STATE_PROBING_TARGET {
		t.Fatalf("background probe state=%v", got.GetState())
	}
	var probes int
	if err := h.store.DB().QueryRowContext(h.ctx, `
SELECT COUNT(1) FROM control_outbox WHERE session_id = ? AND task_id = ? AND kind = 'PROBE_TASK_STATE'`,
		sid, tk.GetTaskId()).Scan(&probes); err != nil || probes != 1 {
		t.Fatalf("background probe rows=%d err=%v", probes, err)
	}
}

func TestCheckinDoesNotResumeSuspendedSessionBeforePoll(t *testing.T) {
	h := newLifecycleHarness(t, Config{
		Interval: time.Second, OfflineGrace: 10 * time.Second, LostGrace: 60 * time.Second,
	})
	sid := h.checkin(t, "implant-recheckin", "", 10)
	h.clock = h.clock.Add(21 * time.Second)
	if rep, err := h.rec.Tick(h.ctx); err != nil || rep.SessionsOffline != 1 {
		t.Fatalf("initial offline tick = %+v err=%v", rep, err)
	}
	again := h.checkin(t, "implant-recheckin", "", 10)
	if again != sid {
		t.Fatalf("recheckin created a new session %s instead of reusing %s", again, sid)
	}
	var state string
	if err := h.store.DB().QueryRowContext(h.ctx, `SELECT state FROM sessions WHERE session_id = ?`, sid).Scan(&state); err != nil {
		t.Fatal(err)
	}
	if state != "SUSPENDED_OFFLINE" {
		t.Fatalf("checkin resumed session before authenticated poll: %q", state)
	}
	if got := h.outboxCount(t, "session.online", sid); got != 1 {
		t.Fatalf("suspended recheckin emitted session.online: count=%d", got)
	}
	resumed, err := h.eng.TouchSession(h.ctx, sid, h.clock)
	if err != nil || !resumed.Resumed {
		t.Fatalf("first poll resume = %+v err=%v", resumed, err)
	}
	if got := h.outboxCount(t, "session.resumed", sid); got != 1 {
		t.Fatalf("first poll session.resumed events=%d", got)
	}
}
