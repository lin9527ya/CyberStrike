package task

import (
	"testing"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

func TestTaskAcceptsResultStates(t *testing.T) {
	h := newHarness(t)
	sid := h.checkin(t, "implant-accept", "machine-accept", []string{"127.0.0.1"})

	tk, err := h.eng.Create(h.ctx, CreateInput{
		SessionID: sid, CapabilityID: "linux.whoami", ParamsJSON: []byte(`{}`),
		IdempotencyKey: "idem-accept-1", TraceID: "trace-accept-1", ActorID: "operator",
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if ok, err := h.eng.TaskAcceptsResult(h.ctx, tk.GetTaskId(), sid); err != nil || ok {
		t.Fatalf("queued task accepts result = (%v, %v), want false before dispatch", ok, err)
	}
	if ok, _ := h.eng.TaskAcceptsResult(h.ctx, tk.GetTaskId(), "other-session"); ok {
		t.Fatal("task accepted a result for another session")
	}
	if ok, _ := h.eng.TaskAcceptsResult(h.ctx, "missing-task", sid); ok {
		t.Fatal("missing task accepted a result")
	}

	if _, err := h.eng.DispatchForSession(h.ctx, sid); err != nil {
		t.Fatalf("dispatch: %v", err)
	}
	if ok, _ := h.eng.TaskAcceptsResult(h.ctx, tk.GetTaskId(), sid); !ok {
		t.Fatal("dispatched task stopped accepting results")
	}

	// A result arriving while still QUEUED is rejected/ignored (forged or
	// reordered before dispatch) and must not transition the task.
	queued, err := h.eng.Create(h.ctx, CreateInput{
		SessionID: sid, CapabilityID: "linux.hostname", ParamsJSON: []byte(`{}`),
		IdempotencyKey: "idem-accept-queued", TraceID: "trace-accept-queued", ActorID: "operator",
	})
	if err != nil {
		t.Fatalf("create queued: %v", err)
	}
	if err := h.eng.HandleResults(h.ctx, sid, []*pb.TaskResult{{
		TaskId: queued.GetTaskId(), ErrorCode: pb.SemanticErrorCode_SEMANTIC_ERROR_CODE_OK,
		Payload: []byte("queued-bogus"), PayloadType: "cyberstrike.v1.HostnameResult",
	}}); err != nil {
		t.Fatalf("handle queued result: %v", err)
	}
	if got, _ := h.eng.GetTask(h.ctx, queued.GetTaskId()); got.GetState() != pb.TaskState_TASK_STATE_QUEUED {
		t.Fatalf("queued task state changed to %v", got.GetState())
	}
	// Cancel the extra queued task so it does not affect later assertions.
	_, _ = h.eng.CancelTask(h.ctx, queued.GetTaskId(), "cleanup", "operator")

	if err := h.eng.HandleResults(h.ctx, sid, []*pb.TaskResult{{
		TaskId: tk.GetTaskId(), ErrorCode: pb.SemanticErrorCode_SEMANTIC_ERROR_CODE_OK,
	}}); err != nil {
		t.Fatalf("handle results: %v", err)
	}
	if ok, _ := h.eng.TaskAcceptsResult(h.ctx, tk.GetTaskId(), sid); ok {
		t.Fatal("committed task still accepts results")
	}
}
