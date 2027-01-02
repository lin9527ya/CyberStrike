package task

import (
	"bytes"
	"context"
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
	"time"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/blob"
	"github.com/cyberstrike/cyberstrike/internal/store"
	"github.com/cyberstrike/cyberstrike/internal/worldmodel"
)

type harness struct {
	ctx   context.Context
	store *store.Store
	world *worldmodel.Service
	blobs *blob.Store
	eng   *Engine
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	ctx := context.Background()
	db, err := store.Open(filepath.Join(t.TempDir(), "task.db"))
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
	w := worldmodel.New(st)
	h := &harness{ctx: ctx, store: st, world: w, blobs: bs, eng: New(st, w, bs)}
	now := time.Now().UTC().UnixMilli()
	if _, err := db.ExecContext(ctx, `
INSERT INTO listeners (listener_id, name, kind, url, vrf_id, allowed_cidrs_json, status, created_at, updated_at)
VALUES ('listener-1', 'lab', 'HTTP', 'http://127.0.0.1:8080', 'vrf-1', '["127.0.0.0/8"]', 'ACTIVE', ?, ?)`, now, now); err != nil {
		t.Fatalf("insert listener: %v", err)
	}
	return h
}

func (h *harness) checkin(t *testing.T, implantUUID, machineID string, ips []string) string {
	t.Helper()
	sid, err := h.world.RegisterCheckin(h.ctx, worldmodel.CheckinInput{
		TraceID: "trace-checkin", ListenerID: "listener-1", VRFID: "vrf-1",
		ImplantUUID: implantUUID,
		Report: &pb.CheckinReport{
			ImplantUuid: implantUUID, Hostname: "host-" + implantUUID, OsFamily: "linux",
			OsBuild: "test", Arch: "amd64", Username: "user", Uid: 1000,
			MachineId: machineID, SleepSec: 1, JitterPct: 10, IpAddresses: ips,
		},
		Now: time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("register checkin: %v", err)
	}
	return sid
}

func TestTaskLifecycleIdempotencyAndScope(t *testing.T) {
	h := newHarness(t)
	sid := h.checkin(t, "implant-1", "machine-1", []string{"127.0.0.1"})

	created, err := h.eng.Create(h.ctx, CreateInput{
		SessionID: sid, CapabilityID: "linux.whoami", ParamsJSON: []byte(`{}`),
		IdempotencyKey: "idem-1", TraceID: "trace-task-1", ActorID: "op-1",
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if created.GetState() != pb.TaskState_TASK_STATE_QUEUED {
		t.Fatalf("initial state = %v, want QUEUED", created.GetState())
	}
	again, err := h.eng.Create(h.ctx, CreateInput{
		SessionID: sid, CapabilityID: "linux.whoami", ParamsJSON: []byte(`{}`),
		IdempotencyKey: "idem-1", TraceID: "trace-task-1", ActorID: "op-1",
	})
	if err != nil || again.GetTaskId() != created.GetTaskId() {
		t.Fatalf("idempotent create returned %v, %v", again, err)
	}

	dispatches, err := h.eng.DispatchForSession(h.ctx, sid)
	if err != nil || len(dispatches) != 1 {
		t.Fatalf("dispatch = %d tasks, err=%v", len(dispatches), err)
	}
	if dispatches[0].GetTaskId() != created.GetTaskId() || dispatches[0].GetCapabilityId() != "linux.whoami" {
		t.Fatalf("unexpected dispatch: %+v", dispatches[0])
	}
	dispatches, err = h.eng.DispatchForSession(h.ctx, sid)
	if err != nil || len(dispatches) != 0 {
		t.Fatalf("immediate redispatch = %d tasks, err=%v", len(dispatches), err)
	}

	var beforeObs int
	if err := h.store.DB().QueryRowContext(h.ctx, `SELECT COUNT(1) FROM observations`).Scan(&beforeObs); err != nil {
		t.Fatalf("count obs: %v", err)
	}
	result := &pb.TaskResult{
		TaskId: created.GetTaskId(), ErrorCode: pb.SemanticErrorCode_SEMANTIC_ERROR_CODE_OK,
		Payload: []byte("whoami-result"), PayloadType: "cyberstrike.v1.WhoamiResult",
	}
	if err := h.eng.HandleResults(h.ctx, sid, []*pb.TaskResult{result}); err != nil {
		t.Fatalf("handle result: %v", err)
	}
	got, err := h.eng.GetTask(h.ctx, created.GetTaskId())
	if err != nil {
		t.Fatalf("get task: %v", err)
	}
	if got.GetState() != pb.TaskState_TASK_STATE_COMMITTED || got.GetErrorCode() != pb.SemanticErrorCode_SEMANTIC_ERROR_CODE_OK {
		t.Fatalf("final task = state %v err %v", got.GetState(), got.GetErrorCode())
	}
	if !bytes.Equal(got.GetResultPayload(), []byte("whoami-result")) {
		t.Fatalf("result payload = %q", got.GetResultPayload())
	}
	var afterObs int
	_ = h.store.DB().QueryRowContext(h.ctx, `SELECT COUNT(1) FROM observations`).Scan(&afterObs)
	if afterObs != beforeObs+1 {
		t.Fatalf("observations after result = %d, want %d", afterObs, beforeObs+1)
	}
	var transitions int
	_ = h.store.DB().QueryRowContext(h.ctx, `SELECT COUNT(1) FROM task_transitions WHERE task_id = ?`, created.GetTaskId()).Scan(&transitions)
	if transitions < 5 {
		t.Fatalf("transitions = %d, want at least 5", transitions)
	}

	// Duplicate result must not duplicate observations or state changes.
	if err := h.eng.HandleResults(h.ctx, sid, []*pb.TaskResult{result}); err != nil {
		t.Fatalf("duplicate result: %v", err)
	}
	var afterDup int
	_ = h.store.DB().QueryRowContext(h.ctx, `SELECT COUNT(1) FROM observations`).Scan(&afterDup)
	if afterDup != afterObs {
		t.Fatalf("duplicate result appended observations: %d -> %d", afterObs, afterDup)
	}

	// Out-of-scope RoE is a hard policy denial persisted as REJECTED_POLICY
	// with a structured verdict (and is never overridable by --force).
	outSession := h.checkin(t, "implant-2", "machine-2", []string{"10.0.0.5"})
	rejected, err := h.eng.Create(h.ctx, CreateInput{
		SessionID: outSession, CapabilityID: "linux.whoami", ParamsJSON: []byte(`{}`),
		IdempotencyKey: "idem-out", TraceID: "trace-out", ActorID: "op-1", Force: true,
	})
	if err != nil {
		t.Fatalf("out-of-scope create returned error: %v", err)
	}
	if rejected.GetState() != pb.TaskState_TASK_STATE_REJECTED_POLICY {
		t.Fatalf("out-of-scope state = %v, want REJECTED_POLICY", rejected.GetState())
	}
	if rejected.GetPolicyVerdict().GetVerdict() != pb.PolicyVerdictKind_POLICY_VERDICT_KIND_HARD_DENY ||
		rejected.GetPolicyVerdict().GetTrack() != pb.PolicyTrack_POLICY_TRACK_ROE {
		t.Fatalf("out-of-scope verdict = %+v", rejected.GetPolicyVerdict())
	}
	if !strings.Contains(rejected.GetErrorDetail(), "RoE") {
		t.Fatalf("out-of-scope detail = %q", rejected.GetErrorDetail())
	}
}

func TestLargeResultOffloadedToBlob(t *testing.T) {
	h := newHarness(t)
	sid := h.checkin(t, "implant-1", "machine-1", []string{"127.0.0.1"})
	created, err := h.eng.Create(h.ctx, CreateInput{
		SessionID: sid, CapabilityID: "linux.cat", ParamsJSON: []byte(`{"path":"/etc/hostname"}`),
		IdempotencyKey: "idem-big", TraceID: "trace-big", ActorID: "op-1",
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if _, err := h.eng.DispatchForSession(h.ctx, sid); err != nil {
		t.Fatalf("dispatch: %v", err)
	}
	payload := bytes.Repeat([]byte("A"), inlineResultLimit+100)
	if err := h.eng.HandleResults(h.ctx, sid, []*pb.TaskResult{{
		TaskId: created.GetTaskId(), ErrorCode: pb.SemanticErrorCode_SEMANTIC_ERROR_CODE_OK,
		Payload: payload, PayloadType: "cyberstrike.v1.FileContentResult",
	}}); err != nil {
		t.Fatalf("handle result: %v", err)
	}
	got, err := h.eng.GetTask(h.ctx, created.GetTaskId())
	if err != nil {
		t.Fatalf("get task: %v", err)
	}
	if got.GetResultArtifactId() == "" {
		t.Fatal("large result was not offloaded")
	}
	if len(got.GetResultPayload()) != 0 {
		t.Fatalf("offloaded task still has %d inline bytes", len(got.GetResultPayload()))
	}
	stored, err := h.blobs.Get(got.GetResultArtifactId())
	if err != nil || !bytes.Equal(stored, payload) {
		t.Fatalf("blob content mismatch: err=%v len=%d", err, len(stored))
	}
}

func TestHandleResultsObserverRunsAfterCommit(t *testing.T) {
	h := newHarness(t)
	sid := h.checkin(t, "implant-observer", "machine-observer", []string{"127.0.0.1"})
	created, err := h.eng.Create(h.ctx, CreateInput{
		SessionID: sid, CapabilityID: "linux.whoami", ParamsJSON: []byte(`{"k":"v"}`),
		IdempotencyKey: "idem-observer", TraceID: "trace-observer", ActorID: "op-observer",
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if _, err := h.eng.DispatchForSession(h.ctx, sid); err != nil {
		t.Fatalf("dispatch: %v", err)
	}
	var events []ResultEvent
	h.eng.SetResultObserver(func(ctx context.Context, ev ResultEvent) {
		// Must run outside the HandleResults write transaction; a nested
		// Store.Write would deadlock on the single-writer store.
		if err := h.store.Write(ctx, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `UPDATE tasks SET updated_at = updated_at WHERE task_id = ?`, ev.TaskID)
			return err
		}); err != nil {
			t.Errorf("observer store write: %v", err)
		}
		events = append(events, ev)
	})
	result := &pb.TaskResult{
		TaskId: created.GetTaskId(), ErrorCode: pb.SemanticErrorCode_SEMANTIC_ERROR_CODE_OK,
		Payload: []byte("observer-result"), PayloadType: "application/octet-stream",
	}
	if err := h.eng.HandleResults(h.ctx, sid, []*pb.TaskResult{result}); err != nil {
		t.Fatalf("handle result: %v", err)
	}
	if len(events) != 1 {
		t.Fatalf("observer events = %d, want 1", len(events))
	}
	ev := events[0]
	if ev.TaskID != created.GetTaskId() || ev.SessionID != sid || ev.CapabilityID != "linux.whoami" ||
		ev.ActorID != "op-observer" || ev.TraceID != "trace-observer" ||
		ev.FinalState != StateCommitted || ev.ErrorCode != "OK" ||
		string(ev.ParamsJSON) != `{"k":"v"}` || ev.PayloadType != "application/octet-stream" ||
		string(ev.Payload) != "observer-result" {
		t.Fatalf("observer event = %+v", ev)
	}
	// A replayed result is already committed and must not notify again.
	if err := h.eng.HandleResults(h.ctx, sid, []*pb.TaskResult{result}); err != nil {
		t.Fatalf("replay handle result: %v", err)
	}
	if len(events) != 1 {
		t.Fatalf("observer replayed events = %d, want 1", len(events))
	}
}
