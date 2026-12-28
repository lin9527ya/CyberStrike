package main

import (
	"fmt"
	"testing"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

func testResult(taskID string) *pb.TaskResult {
	return &pb.TaskResult{TaskId: taskID}
}

func TestExecutedRingProbeDistinguishesCachedEvictedAndUnknown(t *testing.T) {
	ring := newExecutedRing(2)
	ring.Put(testResult("task-a"))
	ring.Put(testResult("task-b"))
	ring.Put(testResult("task-c")) // evicts task-a

	if res, evicted := ring.Probe("task-b"); res == nil || res.GetTaskId() != "task-b" || evicted {
		t.Fatalf("probe task-b = (%v, %v), want cached result", res, evicted)
	}
	if res, evicted := ring.Probe("task-a"); res != nil || !evicted {
		t.Fatalf("probe task-a = (%v, %v), want evicted", res, evicted)
	}
	if res, evicted := ring.Probe("task-never-seen"); res != nil || evicted {
		t.Fatalf("probe task-never-seen = (%v, %v), want not received", res, evicted)
	}
	if ring.Get("task-a") != nil {
		t.Fatal("evicted task still returned by Get")
	}
}

func TestExecutedRingEvictedWindowIsBounded(t *testing.T) {
	ring := newExecutedRing(1) // eviction window holds two IDs
	for i := 0; i < 5; i++ {
		ring.Put(testResult(fmt.Sprintf("task-%d", i)))
	}
	// task-0 and task-1 have both fallen out of the evicted window.
	if res, evicted := ring.Probe("task-0"); res != nil || evicted {
		t.Fatalf("old evicted task-0 = (%v, %v), want forgotten", res, evicted)
	}
	// task-4 is still cached.
	if res, evicted := ring.Probe("task-4"); res == nil || evicted {
		t.Fatalf("task-4 = (%v, %v), want cached", res, evicted)
	}
}

func TestHandleTaskControlProbeReplies(t *testing.T) {
	ring := newExecutedRing(2)
	ring.Put(testResult("cached"))
	ring.Put(testResult("cached-2"))
	ring.Put(testResult("cached-3")) // evicts "cached"
	cancelled := newBoundedIDSet(8)

	cases := []struct {
		taskID string
		state  pb.TargetTaskState
		cached bool
	}{
		{"cached-3", pb.TargetTaskState_TARGET_TASK_STATE_ALREADY_EXECUTED, true},
		{"cached", pb.TargetTaskState_TARGET_TASK_STATE_UNKNOWN_EVICTED, false},
		{"never", pb.TargetTaskState_TARGET_TASK_STATE_NOT_RECEIVED, false},
	}
	for _, tc := range cases {
		replies := handleTaskControl(&pb.ControlMessage{
			Body: &pb.ControlMessage_ProbeTaskState{ProbeTaskState: &pb.ProbeTaskState{TaskId: tc.taskID}},
		}, ring, cancelled, nil)
		if len(replies) != 1 {
			t.Fatalf("probe %s replies=%d, want 1", tc.taskID, len(replies))
		}
		reply := replies[0].GetTaskStateReply()
		if reply == nil {
			t.Fatalf("probe %s: reply is not TaskStateReply", tc.taskID)
		}
		if reply.GetTaskId() != tc.taskID || reply.GetState() != tc.state {
			t.Fatalf("probe %s = (%s, %s), want (%s, %s)", tc.taskID, reply.GetTaskId(), reply.GetState(), tc.taskID, tc.state)
		}
		if tc.cached && reply.GetCachedResult() == nil {
			t.Fatalf("probe %s: missing cached result", tc.taskID)
		}
		if !tc.cached && reply.GetCachedResult() != nil {
			t.Fatalf("probe %s: unexpected cached result", tc.taskID)
		}
	}
}

func TestHandleTaskControlCancelRepliesAndTracks(t *testing.T) {
	ring := newExecutedRing(4)
	ring.Put(testResult("executed"))
	cancelled := newBoundedIDSet(8)

	// Cancelling an already executed task must not claim cancellation: the
	// cached result converges the server to COMPLETED_AFTER_CANCEL.
	if replies := handleTaskControl(&pb.ControlMessage{
		Body: &pb.ControlMessage_CancelTask{CancelTask: &pb.CancelTask{TaskId: "executed", Reason: "stop"}},
	}, ring, cancelled, nil); len(replies) != 0 {
		t.Fatalf("cancel executed task replies=%d, want 0", len(replies))
	}
	if cancelled.Has("executed") {
		t.Fatal("executed task was marked cancelled")
	}

	// Cancelling a task that never reached the ring confirms cancellation and
	// blocks a late dispatch from executing it.
	for attempt := 0; attempt < 2; attempt++ {
		replies := handleTaskControl(&pb.ControlMessage{
			Body: &pb.ControlMessage_CancelTask{CancelTask: &pb.CancelTask{TaskId: "pending"}},
		}, ring, cancelled, nil)
		if len(replies) != 1 {
			t.Fatalf("cancel unknown task attempt %d replies=%d, want 1", attempt, len(replies))
		}
		tc := replies[0].GetTaskCancelled()
		if tc == nil || tc.GetTaskId() != "pending" || !tc.GetCancelled() {
			t.Fatalf("cancel reply = %v, want cancelled pending", replies[0])
		}
	}
	if !cancelled.Has("pending") {
		t.Fatal("cancelled task not remembered")
	}
}

func TestHandleTaskControlIgnoresOtherMessages(t *testing.T) {
	ring := newExecutedRing(4)
	cancelled := newBoundedIDSet(4)
	if replies := handleTaskControl(&pb.ControlMessage{
		Body: &pb.ControlMessage_UpdateEndpoints{UpdateEndpoints: &pb.UpdateEndpoints{RolloutGeneration: 2}},
	}, ring, cancelled, nil); len(replies) != 0 {
		t.Fatalf("update_endpoints replies=%d, want 0", len(replies))
	}
	if replies := handleTaskControl(nil, ring, cancelled, nil); len(replies) != 0 {
		t.Fatalf("nil control replies=%d, want 0", len(replies))
	}
	if replies := handleTaskControl(&pb.ControlMessage{
		Body: &pb.ControlMessage_CancelTask{CancelTask: &pb.CancelTask{}},
	}, ring, cancelled, nil); len(replies) != 0 {
		t.Fatalf("empty cancel replies=%d, want 0", len(replies))
	}
}

func TestBoundedIDSetEvictsOldest(t *testing.T) {
	set := newBoundedIDSet(2)
	set.Add("a")
	set.Add("b")
	set.Add("a") // duplicate does not extend the window
	set.Add("c")
	if set.Has("a") {
		t.Fatal("oldest id a should have been evicted")
	}
	if !set.Has("b") || !set.Has("c") {
		t.Fatal("recent ids b/c missing")
	}
}

func TestExecutedRingByteBudgetEvictsOldest(t *testing.T) {
	big := func(id string, n int) *pb.TaskResult {
		return &pb.TaskResult{TaskId: id, Payload: make([]byte, n)}
	}
	r := newExecutedRing(8)
	r.byteLimit = 1000
	r.Put(big("a", 400))
	r.Put(big("b", 400))
	r.Put(big("c", 400)) // 1200 > 1000: evicts a, leaving 800
	if _, evicted := r.Probe("a"); !evicted {
		t.Fatal("oldest large result was not evicted into the evicted window")
	}
	if r.Get("b") == nil || r.Get("c") == nil {
		t.Fatal("recent results missing after byte-budget eviction")
	}
	// Replacing an existing entry adjusts the budget instead of adding.
	r.Put(big("b", 100))
	if r.Get("c") == nil {
		t.Fatal("replacement wrongly evicted another entry")
	}
	// A single oversized result is retained (needed while it is being streamed).
	r.Put(big("huge", 5000))
	if r.Get("huge") == nil {
		t.Fatal("single oversized result was evicted immediately")
	}
	if r.Get("b") != nil || r.Get("c") != nil {
		t.Fatal("older results should have been evicted to keep only the oversized one")
	}
}
