package task

import (
	"errors"
	"testing"
	"time"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/capability"
)

func TestTargetRateLockKeys(t *testing.T) {
	desc := capability.Builtin{RuntimeTargetLocks: []string{"target", "pid", "missing"}}
	keys := TargetRateLockKeys(desc, []byte(`{"target":" 10.0.0.5:445 ","pid":1234,"extra":"x"}`))
	if len(keys) != 2 || keys[0] != "pid=1234" || keys[1] != "target=10.0.0.5:445" {
		t.Fatalf("keys = %#v", keys)
	}
	if got := TargetRateLockKeys(desc, []byte(`{"target":{"nested":true}}`)); len(got) != 0 {
		t.Fatalf("non-scalar params produced keys %#v", got)
	}
	if got := TargetRateLockKeys(capability.Builtin{}, []byte(`{"target":"x"}`)); got != nil {
		t.Fatalf("capability without target_locks produced %#v", got)
	}
	if got := TargetRateLockKey(" target ", " value "); got != "target=value" {
		t.Fatalf("canonical key = %q", got)
	}
}

func TestTaskCreateTargetRateLockEnforcement(t *testing.T) {
	h := newHarness(t)
	sid := h.checkin(t, "implant-rate", "machine-rate", []string{"127.0.0.1"})
	now := time.Now().UTC().UnixMilli()
	lockedTarget := `{"target":"10.0.0.5:80"}`
	if _, err := h.store.DB().ExecContext(h.ctx, `
INSERT INTO target_rate_locks (lock_key, active_holder_id, window_start_at, window_req_count, max_req_per_window, expires_at, window_seconds)
VALUES ('target=10.0.0.5:80', 'op-1', ?, 0, 2, ?, 60)`, now, now+60000); err != nil {
		t.Fatalf("insert lock: %v", err)
	}
	create := func(actor, key, params string) (*pb.Task, error) {
		return h.eng.Create(h.ctx, CreateInput{
			SessionID: sid, CapabilityID: "linux.port_check", ParamsJSON: []byte(params),
			IdempotencyKey: key, TraceID: "trace-" + key, ActorID: actor,
		})
	}

	first, err := create("op-1", "rate-1", lockedTarget)
	if err != nil {
		t.Fatalf("first locked create: %v", err)
	}
	if first.GetState() != pb.TaskState_TASK_STATE_QUEUED {
		t.Fatalf("first state = %v", first.GetState())
	}
	if _, err := create("op-1", "rate-2", lockedTarget); err != nil {
		t.Fatalf("second locked create: %v", err)
	}
	var count uint32
	if err := h.store.DB().QueryRowContext(h.ctx, `SELECT window_req_count FROM target_rate_locks WHERE lock_key = 'target=10.0.0.5:80'`).Scan(&count); err != nil || count != 2 {
		t.Fatalf("window_req_count = %d err=%v, want 2", count, err)
	}
	if _, err := create("op-1", "rate-3", lockedTarget); !errors.Is(err, ErrTargetRateLockExceeded) {
		t.Fatalf("third create err = %v, want ErrTargetRateLockExceeded", err)
	}
	// Rejected task must not leave a task row behind.
	var n int
	_ = h.store.DB().QueryRowContext(h.ctx, `SELECT COUNT(1) FROM tasks WHERE idempotency_key = 'rate-3'`).Scan(&n)
	if n != 0 {
		t.Fatalf("rate-limited task row count = %d, want 0", n)
	}
	if _, err := create("op-2", "rate-other", lockedTarget); !errors.Is(err, ErrTargetRateLockHeld) {
		t.Fatalf("other holder err = %v, want ErrTargetRateLockHeld", err)
	}
	// A different lock key is unaffected.
	if other, err := create("op-2", "rate-free", `{"target":"10.0.0.6:80"}`); err != nil || other.GetState() != pb.TaskState_TASK_STATE_QUEUED {
		t.Fatalf("unrelated target create = %+v err=%v", other, err)
	}
	// Expired locks are ignored and cleaned lazily.
	if _, err := h.store.DB().ExecContext(h.ctx, `UPDATE target_rate_locks SET expires_at = 1 WHERE lock_key = 'target=10.0.0.5:80'`); err != nil {
		t.Fatal(err)
	}
	if _, err := create("op-2", "rate-expired", lockedTarget); err != nil {
		t.Fatalf("expired lock create: %v", err)
	}
	if err := h.store.DB().QueryRowContext(h.ctx, `SELECT COUNT(1) FROM target_rate_locks WHERE lock_key = 'target=10.0.0.5:80'`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("expired lock row count = %d err=%v, want 0", n, err)
	}

	// Idempotent replay returns the original task without consuming budget.
	if _, err := h.store.DB().ExecContext(h.ctx, `
INSERT INTO target_rate_locks (lock_key, active_holder_id, window_start_at, window_req_count, max_req_per_window, expires_at, window_seconds)
VALUES ('target=idem.example:80', 'op-1', ?, 0, 5, ?, 60)`, now, now+60000); err != nil {
		t.Fatal(err)
	}
	idemParams := `{"target":"idem.example:80"}`
	a, err := create("op-1", "rate-idem", idemParams)
	if err != nil {
		t.Fatalf("idem first: %v", err)
	}
	b, err := create("op-1", "rate-idem", idemParams)
	if err != nil || b.GetTaskId() != a.GetTaskId() {
		t.Fatalf("idem replay = %+v err=%v", b, err)
	}
	if err := h.store.DB().QueryRowContext(h.ctx, `SELECT window_req_count FROM target_rate_locks WHERE lock_key = 'target=idem.example:80'`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("idempotent replay consumed lock budget: count=%d err=%v", count, err)
	}
}

func TestDispatchCarriesInteractiveBoost(t *testing.T) {
	h := newHarness(t)
	sid := h.checkin(t, "implant-boost", "machine-boost", []string{"127.0.0.1"})
	// Approve/envelope path for linux.inject is exercised elsewhere; here we
	// only verify the dispatch metadata mapping from capability behavior.
	if _, err := h.eng.Create(h.ctx, CreateInput{
		SessionID: sid, CapabilityID: "linux.whoami", ParamsJSON: []byte(`{}`),
		IdempotencyKey: "boost-whoami", TraceID: "trace-boost", ActorID: "op-1",
	}); err != nil {
		t.Fatalf("create whoami: %v", err)
	}
	dispatches, err := h.eng.DispatchForSession(h.ctx, sid)
	if err != nil || len(dispatches) != 1 || dispatches[0].GetInteractiveBoost() {
		t.Fatalf("whoami dispatches = %+v err=%v", dispatches, err)
	}
	// Verify metadata source used by DispatchForSession.
	desc, ok := capability.Lookup("linux.inject")
	if !ok || !desc.Behaviors["requires_interactive_boost"] {
		t.Fatalf("linux.inject interactive boost metadata missing: %+v", desc)
	}
}
