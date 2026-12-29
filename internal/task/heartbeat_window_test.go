package task

import (
	"testing"
	"time"
)

func (h *harness) setSessionHeartbeat(t *testing.T, sessionID string, sleep, jitter uint32, window string) {
	t.Helper()
	if _, err := h.store.DB().ExecContext(h.ctx, `
UPDATE sessions SET hb_sleep_sec = ?, hb_jitter_pct = ?, hb_work_window = ?, hb_generation = hb_generation + 1
WHERE session_id = ?`, sleep, jitter, window, sessionID); err != nil {
		t.Fatalf("set heartbeat override: %v", err)
	}
}

func (h *harness) taskDeadlineMS(t *testing.T, taskID string) int64 {
	t.Helper()
	var deadline int64
	if err := h.store.DB().QueryRowContext(h.ctx, `SELECT deadline_at FROM tasks WHERE task_id = ?`, taskID).Scan(&deadline); err != nil {
		t.Fatalf("read deadline: %v", err)
	}
	return deadline
}

func (h *harness) taskState(t *testing.T, taskID string) string {
	t.Helper()
	var state string
	if err := h.store.DB().QueryRowContext(h.ctx, `SELECT state FROM tasks WHERE task_id = ?`, taskID).Scan(&state); err != nil {
		t.Fatalf("read state: %v", err)
	}
	return state
}

func TestTaskDeadlineUsesEffectiveHeartbeatAndWorkWindow(t *testing.T) {
	h := newHarness(t)
	sid := h.checkin(t, "implant-hb", "machine-hb", []string{"127.0.0.1"})
	now := time.Date(2026, 1, 5, 8, 0, 0, 0, time.UTC) // Monday, before the 09:00 window
	h.eng.now = func() time.Time { return now }

	// Override sleep=120s jitter=0 with a 09:00-10:00 window: the deadline must
	// be extended by the one-hour off-window gap plus 2*120s.
	h.setSessionHeartbeat(t, sid, 120, 0, "Mon 09:00-10:00 UTC")
	created, err := h.eng.Create(h.ctx, CreateInput{
		SessionID: sid, CapabilityID: "linux.whoami", ParamsJSON: []byte(`{}`),
		IdempotencyKey: "hb-gap", TraceID: "trace-hb-gap", ActorID: "op-1",
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	want := now.Add(time.Hour + 240*time.Second)
	got := time.UnixMilli(h.taskDeadlineMS(t, created.GetTaskId())).UTC()
	if diff := got.Sub(want); diff < -time.Second || diff > time.Second {
		t.Fatalf("deadline = %v, want ~%v", got, want)
	}

	// Inside the window there is no gap: only the effective-sleep window applies.
	inside := time.Date(2026, 1, 5, 9, 30, 0, 0, time.UTC)
	now = inside
	created2, err := h.eng.Create(h.ctx, CreateInput{
		SessionID: sid, CapabilityID: "linux.whoami", ParamsJSON: []byte(`{}`),
		IdempotencyKey: "hb-inside", TraceID: "trace-hb-inside", ActorID: "op-1",
	})
	if err != nil {
		t.Fatalf("create inside: %v", err)
	}
	want2 := inside.Add(240 * time.Second)
	got2 := time.UnixMilli(h.taskDeadlineMS(t, created2.GetTaskId())).UTC()
	if diff := got2.Sub(want2); diff < -time.Second || diff > time.Second {
		t.Fatalf("in-window deadline = %v, want ~%v", got2, want2)
	}

	// Without an override the reported sleep (1s, jitter 10%) yields the 2m floor.
	now = time.Date(2026, 1, 5, 11, 0, 0, 0, time.UTC) // outside the window, override cleared
	h.setSessionHeartbeat(t, sid, 0, 0, "")
	created3, err := h.eng.Create(h.ctx, CreateInput{
		SessionID: sid, CapabilityID: "linux.whoami", ParamsJSON: []byte(`{}`),
		IdempotencyKey: "hb-cleared", TraceID: "trace-hb-cleared", ActorID: "op-1",
	})
	if err != nil {
		t.Fatalf("create cleared: %v", err)
	}
	want3 := now.Add(2 * time.Minute)
	got3 := time.UnixMilli(h.taskDeadlineMS(t, created3.GetTaskId())).UTC()
	if diff := got3.Sub(want3); diff < -time.Second || diff > time.Second {
		t.Fatalf("cleared deadline = %v, want ~%v", got3, want3)
	}
}

func TestProbeOverdueCountsOnlyInWindowTime(t *testing.T) {
	h := newHarness(t)
	sid := h.checkin(t, "implant-probe", "machine-probe", []string{"127.0.0.1"})
	now := time.Date(2026, 1, 5, 8, 0, 0, 0, time.UTC) // Monday 08:00
	h.eng.now = func() time.Time { return now }
	// Effective sleep 60s jitter 0: overdue threshold = 2*60s + 12s = 132s.
	h.setSessionHeartbeat(t, sid, 60, 0, "Mon 09:00-09:03 UTC")
	created, err := h.eng.Create(h.ctx, CreateInput{
		SessionID: sid, CapabilityID: "linux.whoami", ParamsJSON: []byte(`{}`),
		IdempotencyKey: "probe-window", TraceID: "trace-probe-window", ActorID: "op-1",
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if _, err := h.eng.DispatchForSession(h.ctx, sid); err != nil {
		t.Fatalf("dispatch: %v", err)
	}
	if got := h.taskState(t, created.GetTaskId()); got != StateDispatched {
		t.Fatalf("state after dispatch = %s", got)
	}

	// 08:30: wall age is 30m but all of it is off-window -> no probe.
	now = time.Date(2026, 1, 5, 8, 30, 0, 0, time.UTC)
	if err := h.eng.ProbeOverdue(h.ctx, sid, now); err != nil {
		t.Fatalf("probe off-window: %v", err)
	}
	if got := h.taskState(t, created.GetTaskId()); got != StateDispatched {
		t.Fatalf("off-window probe changed state to %s", got)
	}

	// 09:02:00: 120s of in-window time (< 132s) -> still not overdue.
	now = time.Date(2026, 1, 5, 9, 2, 0, 0, time.UTC)
	if err := h.eng.ProbeOverdue(h.ctx, sid, now); err != nil {
		t.Fatalf("probe before threshold: %v", err)
	}
	if got := h.taskState(t, created.GetTaskId()); got != StateDispatched {
		t.Fatalf("early in-window probe changed state to %s", got)
	}

	// 09:02:20: 140s of in-window time (>= 132s) -> probing.
	now = time.Date(2026, 1, 5, 9, 2, 20, 0, time.UTC)
	if err := h.eng.ProbeOverdue(h.ctx, sid, now); err != nil {
		t.Fatalf("probe after threshold: %v", err)
	}
	if got := h.taskState(t, created.GetTaskId()); got != StateProbingTarget {
		t.Fatalf("state after in-window threshold = %s, want PROBING_TARGET", got)
	}

	// The window closed at 09:03. An hour and a half later only 40s of
	// in-window time elapsed since the probe (09:02:20 -> 09:03:00), far below
	// uncertain = 2*expectedPoll(60s) + 60s = 180s: must stay PROBING_TARGET
	// even though wall time is huge.
	now = time.Date(2026, 1, 5, 10, 30, 0, 0, time.UTC)
	if err := h.eng.ProbeOverdue(h.ctx, sid, now); err != nil {
		t.Fatalf("probe after window close: %v", err)
	}
	if got := h.taskState(t, created.GetTaskId()); got != StateProbingTarget {
		t.Fatalf("off-window probe timeout changed state to %s", got)
	}
	// Next Monday 09:02:30: 40s + 150s = 190s >= 180s -> UNCERTAIN_MANUAL_CHECK.
	now = time.Date(2026, 1, 12, 9, 2, 30, 0, time.UTC)
	if err := h.eng.ProbeOverdue(h.ctx, sid, now); err != nil {
		t.Fatalf("probe next window: %v", err)
	}
	if got := h.taskState(t, created.GetTaskId()); got != StateUncertainManualCheck {
		t.Fatalf("state after accumulated in-window timeout = %s, want UNCERTAIN_MANUAL_CHECK", got)
	}
}

func TestTaskDeadlineWindowIncludesLongTail(t *testing.T) {
	if got := taskDeadlineWindow(20, 0, 0); got != defaultTaskTimeout {
		t.Fatalf("below-floor window = %v, want floor %v", got, defaultTaskTimeout)
	}
	if got := taskDeadlineWindow(60, 0, 0); got != 120*time.Second {
		t.Fatalf("no tail window = %v, want 120s", got)
	}
	if got := taskDeadlineWindow(60, 0, 100); got != 240*time.Second {
		t.Fatalf("long-tail window = %v, want 240s", got)
	}
	if got := taskDeadlineWindow(2, 0, 100); got != defaultTaskTimeout {
		t.Fatalf("short long-tail window = %v, want floor %v", got, defaultTaskTimeout)
	}
}

func TestTaskDeadlineUsesLongTailHeartbeat(t *testing.T) {
	h := newHarness(t)
	sid := h.checkin(t, "implant-tail", "machine-tail", []string{"127.0.0.1"})
	now := time.Date(2026, 1, 5, 9, 0, 0, 0, time.UTC)
	h.eng.now = func() time.Time { return now }
	if _, err := h.store.DB().ExecContext(h.ctx, `
UPDATE sessions SET hb_sleep_sec = 120, hb_jitter_pct = 0, hb_long_tail_pct = 100, hb_generation = hb_generation + 1
WHERE session_id = ?`, sid); err != nil {
		t.Fatalf("set long-tail override: %v", err)
	}
	created, err := h.eng.Create(h.ctx, CreateInput{
		SessionID: sid, CapabilityID: "linux.whoami", ParamsJSON: []byte(`{}`),
		IdempotencyKey: "hb-tail", TraceID: "trace-hb-tail", ActorID: "op-1",
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	want := now.Add(480 * time.Second) // MaxInterval(120,0,100)=240s, deadline is 2x.
	got := time.UnixMilli(h.taskDeadlineMS(t, created.GetTaskId())).UTC()
	if diff := got.Sub(want); diff < -time.Second || diff > time.Second {
		t.Fatalf("deadline = %v, want ~%v", got, want)
	}
}
