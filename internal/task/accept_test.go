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
	if ok, err := h.eng.TaskAcceptsResult(h.ctx, tk.GetTaskId(), sid); err != nil || !ok {
		t.Fatalf("queued task accepts result = (%v, %v), want true", ok, err)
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

	if err := h.eng.HandleResults(h.ctx, sid, []*pb.TaskResult{{
		TaskId: tk.GetTaskId(), ErrorCode: pb.SemanticErrorCode_SEMANTIC_ERROR_CODE_OK,
	}}); err != nil {
		t.Fatalf("handle results: %v", err)
	}
	if ok, _ := h.eng.TaskAcceptsResult(h.ctx, tk.GetTaskId(), sid); ok {
		t.Fatal("committed task still accepts results")
	}
}
