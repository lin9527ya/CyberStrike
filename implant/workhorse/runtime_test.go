package main

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

func testDispatch(taskID, capabilityID string) *pb.TaskDispatch {
	return &pb.TaskDispatch{TaskId: taskID, CapabilityId: capabilityID, Params: []byte(`{}`)}
}

func okExecutor(_ context.Context, taskID, _ string, _ []byte) *pb.TaskResult {
	return &pb.TaskResult{
		TaskId: taskID, ErrorCode: pb.SemanticErrorCode_SEMANTIC_ERROR_CODE_OK,
		CompletedAt: timestamppb.Now(),
	}
}

func waitFor(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func collectResults(t *testing.T, rt *taskRuntime, want int, timeout time.Duration) []*pb.TaskResult {
	t.Helper()
	var out []*pb.TaskResult
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		out = append(out, rt.Drain()...)
		if len(out) >= want {
			return out
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %d results, got %d", want, len(out))
	return nil
}

func TestTaskRuntimeRunsTasksConcurrentlyAndWakesSleeper(t *testing.T) {
	blockStarted := make(chan struct{}, 1)
	release := make(chan struct{})
	exec := func(ctx context.Context, taskID, _ string, _ []byte) *pb.TaskResult {
		if taskID == "block" {
			blockStarted <- struct{}{}
			select {
			case <-release:
			case <-ctx.Done():
				return contextResult(taskID, ctx.Err())
			}
		}
		return okExecutor(ctx, taskID, "", nil)
	}
	rt := newTaskRuntime(context.Background(), exec, newBoundedIDSet(64), 2)
	defer rt.Close()

	if outcome, _ := rt.Submit(testDispatch("block", "noop")); outcome != submitQueued {
		t.Fatalf("submit block outcome=%v, want queued", outcome)
	}
	select {
	case <-blockStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("blocking task never started")
	}

	// A sleeper waiting on the runtime wake channel must return as soon as a
	// second task completes, while the first one is still blocked.
	woke := make(chan bool, 1)
	go func() { woke <- sleepCtxOrWake(context.Background(), rt.Wake(), 5*time.Second) }()
	if outcome, _ := rt.Submit(testDispatch("fast", "noop")); outcome != submitQueued {
		t.Fatalf("submit fast outcome=%v, want queued", outcome)
	}
	res := collectResults(t, rt, 1, 2*time.Second)
	if res[0].GetTaskId() != "fast" || res[0].GetErrorCode() != pb.SemanticErrorCode_SEMANTIC_ERROR_CODE_OK {
		t.Fatalf("first result = %v, want fast/OK", res[0])
	}
	select {
	case ok := <-woke:
		if !ok {
			t.Fatal("sleepCtxOrWake returned false without ctx cancellation")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("sleeper was not woken by task completion")
	}
	if !rt.Active() {
		t.Fatal("runtime should still report the blocked task as active")
	}

	close(release)
	res = collectResults(t, rt, 1, 2*time.Second)
	if res[0].GetTaskId() != "block" {
		t.Fatalf("second result = %v, want block", res[0])
	}
	waitFor(t, time.Second, "runtime idle", func() bool { return !rt.Active() })
}

func TestTaskRuntimeDuplicateDispatchRunsOnce(t *testing.T) {
	var calls int32
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	exec := func(ctx context.Context, taskID, _ string, _ []byte) *pb.TaskResult {
		atomic.AddInt32(&calls, 1)
		started <- struct{}{}
		select {
		case <-release:
		case <-ctx.Done():
			return contextResult(taskID, ctx.Err())
		}
		return okExecutor(ctx, taskID, "", nil)
	}
	rt := newTaskRuntime(context.Background(), exec, newBoundedIDSet(64), 2)
	defer rt.Close()

	if outcome, _ := rt.Submit(testDispatch("dup", "noop")); outcome != submitQueued {
		t.Fatalf("first submit outcome=%v, want queued", outcome)
	}
	<-started
	if outcome, _ := rt.Submit(testDispatch("dup", "noop")); outcome != submitDuplicate {
		t.Fatalf("duplicate in-flight submit outcome=%v, want duplicate", outcome)
	}
	close(release)
	collectResults(t, rt, 1, 2*time.Second)
	if got := atomic.LoadInt32(&calls); got != 1 {
		t.Fatalf("executor calls=%d, want 1", got)
	}
}

func TestTaskRuntimeCancelUnknownTaskBlocksLateDispatch(t *testing.T) {
	var calls int32
	exec := func(ctx context.Context, taskID, _ string, _ []byte) *pb.TaskResult {
		atomic.AddInt32(&calls, 1)
		return okExecutor(ctx, taskID, "", nil)
	}
	rt := newTaskRuntime(context.Background(), exec, newBoundedIDSet(64), 2)
	defer rt.Close()

	if outcome := rt.Cancel("never-seen"); outcome != cancelNotReceived {
		t.Fatalf("cancel unknown outcome=%v, want notReceived", outcome)
	}
	if !rt.IsCancelled("never-seen") {
		t.Fatal("cancelled task id was not remembered")
	}
	if outcome, _ := rt.Submit(testDispatch("never-seen", "noop")); outcome != submitCancelled {
		t.Fatalf("submit after cancel outcome=%v, want cancelled", outcome)
	}
	if got := atomic.LoadInt32(&calls); got != 0 {
		t.Fatalf("cancelled task executed %d times, want 0", got)
	}
}

func TestTaskRuntimeCancelQueuedAndRunningTasks(t *testing.T) {
	started := make(chan string, 4)
	blockedDone := make(chan string, 4)
	var queuedRan int32
	exec := func(ctx context.Context, taskID, _ string, _ []byte) *pb.TaskResult {
		started <- taskID
		if taskID == "queued-task" {
			atomic.AddInt32(&queuedRan, 1)
		}
		<-ctx.Done()
		blockedDone <- taskID
		return contextResult(taskID, ctx.Err())
	}
	rt := newTaskRuntime(context.Background(), exec, newBoundedIDSet(64), 1)
	defer rt.Close()

	if outcome, _ := rt.Submit(testDispatch("running-task", "noop")); outcome != submitQueued {
		t.Fatalf("submit running outcome=%v", outcome)
	}
	if got := <-started; got != "running-task" {
		t.Fatalf("started %q, want running-task", got)
	}
	if outcome, _ := rt.Submit(testDispatch("queued-task", "noop")); outcome != submitQueued {
		t.Fatalf("submit queued outcome=%v", outcome)
	}

	// Cancel the queued task: it must be dropped without ever starting.
	if outcome := rt.Cancel("queued-task"); outcome != cancelAccepted {
		t.Fatalf("cancel queued outcome=%v, want accepted", outcome)
	}
	if !rt.IsCancelled("queued-task") {
		t.Fatal("queued cancellation not remembered")
	}
	if outcome, _ := rt.Submit(testDispatch("queued-task", "noop")); outcome != submitCancelled {
		t.Fatalf("resubmit cancelled queued task outcome=%v, want cancelled", outcome)
	}

	// Cancel the running task: its context is cancelled and its result dropped.
	if outcome := rt.Cancel("running-task"); outcome != cancelAccepted {
		t.Fatalf("cancel running outcome=%v, want accepted", outcome)
	}
	select {
	case id := <-blockedDone:
		if id != "running-task" {
			t.Fatalf("cancelled worker reported %q", id)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("running task context was not cancelled")
	}
	waitFor(t, time.Second, "runtime idle after cancel", func() bool { return !rt.Active() })
	if got := atomic.LoadInt32(&queuedRan); got != 0 {
		t.Fatalf("queued task ran %d times after cancellation, want 0", got)
	}
	if res := rt.Drain(); len(res) != 0 {
		t.Fatalf("cancelled tasks produced %d results, want 0", len(res))
	}
	// Cancellation is idempotent and still answers after the entry is gone.
	if outcome := rt.Cancel("running-task"); outcome != cancelNotReceived {
		t.Fatalf("repeat cancel outcome=%v, want notReceived (remembered)", outcome)
	}
}

func TestTaskRuntimeCancelFinishedTaskDefersToResult(t *testing.T) {
	rt := newTaskRuntime(context.Background(), okExecutor, newBoundedIDSet(64), 2)
	defer rt.Close()
	if outcome, _ := rt.Submit(testDispatch("done-task", "noop")); outcome != submitQueued {
		t.Fatalf("submit outcome=%v", outcome)
	}
	waitFor(t, 2*time.Second, "task finished but undrained", func() bool {
		_, cached := rt.Probe("done-task")
		return cached != nil
	})
	if outcome := rt.Cancel("done-task"); outcome != cancelAlreadyExecuted {
		t.Fatalf("cancel finished outcome=%v, want alreadyExecuted", outcome)
	}
	if rt.IsCancelled("done-task") {
		t.Fatal("finished task must not be marked cancelled")
	}
	res := collectResults(t, rt, 1, time.Second)
	if res[0].GetTaskId() != "done-task" {
		t.Fatalf("unexpected result %v", res[0])
	}
}

func TestTaskRuntimeDeadlineMapsToTimeout(t *testing.T) {
	var calls int32
	exec := func(ctx context.Context, taskID, _ string, _ []byte) *pb.TaskResult {
		atomic.AddInt32(&calls, 1)
		<-ctx.Done()
		// Simulate a capability that reports CANCELLED when its ctx expires;
		// the runtime must report TIMEOUT for a deadline.
		return &pb.TaskResult{
			TaskId: taskID, ErrorCode: pb.SemanticErrorCode_SEMANTIC_ERROR_CODE_CANCELLED,
			Detail: "ctx done", CompletedAt: timestamppb.Now(),
		}
	}
	rt := newTaskRuntime(context.Background(), exec, newBoundedIDSet(64), 2)
	defer rt.Close()

	d := testDispatch("slow", "noop")
	d.Deadline = timestamppb.New(time.Now().Add(30 * time.Millisecond))
	if outcome, _ := rt.Submit(d); outcome != submitQueued {
		t.Fatalf("submit outcome=%v", outcome)
	}
	res := collectResults(t, rt, 1, 2*time.Second)
	if res[0].GetErrorCode() != pb.SemanticErrorCode_SEMANTIC_ERROR_CODE_TIMEOUT {
		t.Fatalf("deadline result code=%s, want TIMEOUT (detail=%q)", res[0].GetErrorCode(), res[0].GetDetail())
	}

	// A dispatch whose deadline already passed must time out without running.
	before := atomic.LoadInt32(&calls)
	expired := testDispatch("expired", "noop")
	expired.Deadline = timestamppb.New(time.Now().Add(-time.Second))
	if outcome, _ := rt.Submit(expired); outcome != submitQueued {
		t.Fatalf("submit expired outcome=%v", outcome)
	}
	res = collectResults(t, rt, 1, time.Second)
	if res[0].GetErrorCode() != pb.SemanticErrorCode_SEMANTIC_ERROR_CODE_TIMEOUT {
		t.Fatalf("expired result code=%s, want TIMEOUT", res[0].GetErrorCode())
	}
	if got := atomic.LoadInt32(&calls); got != before {
		t.Fatalf("expired task was executed (%d calls, want %d)", got, before)
	}
}

func TestTaskRuntimeQueueFullReturnsImmediateError(t *testing.T) {
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	exec := func(ctx context.Context, taskID, _ string, _ []byte) *pb.TaskResult {
		started <- struct{}{}
		select {
		case <-release:
		case <-ctx.Done():
			return contextResult(taskID, ctx.Err())
		}
		return okExecutor(ctx, taskID, "", nil)
	}
	rt := newTaskRuntime(context.Background(), exec, newBoundedIDSet(64), 1)
	rt.queueLimit = 1
	defer rt.Close()

	rt.Submit(testDispatch("run", "noop"))
	<-started
	if outcome, immediate := rt.Submit(testDispatch("queued", "noop")); outcome != submitQueued || immediate != nil {
		t.Fatalf("queued submit = (%v, %v), want queued/nil", outcome, immediate)
	}
	outcome, immediate := rt.Submit(testDispatch("overflow", "noop"))
	if outcome != submitQueueFull || immediate == nil {
		t.Fatalf("overflow submit = (%v, %v), want queueFull with immediate result", outcome, immediate)
	}
	if immediate.GetErrorCode() != pb.SemanticErrorCode_SEMANTIC_ERROR_CODE_INTERNAL ||
		immediate.GetDetail() != "task queue full" || immediate.GetTaskId() != "overflow" {
		t.Fatalf("unexpected immediate result: %v", immediate)
	}
	close(release)
	collectResults(t, rt, 2, 2*time.Second)
}

func TestTaskRuntimeAbortAllAllowsRedispatch(t *testing.T) {
	var calls int32
	started := make(chan int32, 4)
	exec := func(ctx context.Context, taskID, _ string, _ []byte) *pb.TaskResult {
		n := atomic.AddInt32(&calls, 1)
		started <- n
		<-ctx.Done()
		return contextResult(taskID, ctx.Err())
	}
	rt := newTaskRuntime(context.Background(), exec, newBoundedIDSet(64), 1)
	defer rt.Close()

	rt.Submit(testDispatch("task-x", "noop"))
	<-started
	rt.AbortAll()
	// The runtime immediately forgets the aborted entry, so a redispatch of
	// the same ID after a re-handshake runs fresh instead of being ignored.
	if outcome, _ := rt.Submit(testDispatch("task-x", "noop")); outcome != submitQueued {
		t.Fatalf("resubmit after abort outcome=%v, want queued", outcome)
	}
	// First aborted run exits on ctx cancel; second run starts once the single
	// worker is free again.
	waitFor(t, 2*time.Second, "second run started", func() bool {
		select {
		case n := <-started:
			return n == 2
		case <-time.After(10 * time.Millisecond):
			return false
		}
	})
	rt.Close()
	if res := rt.Drain(); len(res) != 0 {
		t.Fatalf("aborted/closed tasks produced %d results, want 0", len(res))
	}
	if outcome, _ := rt.Submit(testDispatch("after-close", "noop")); outcome != submitCancelled {
		t.Fatalf("submit after close outcome=%v, want cancelled", outcome)
	}
}

func TestHandleTaskControlWithRuntimeReportsRunningAndCancels(t *testing.T) {
	started := make(chan struct{}, 1)
	exec := func(ctx context.Context, taskID, _ string, _ []byte) *pb.TaskResult {
		started <- struct{}{}
		<-ctx.Done()
		return contextResult(taskID, ctx.Err())
	}
	cancelled := newBoundedIDSet(16)
	rt := newTaskRuntime(context.Background(), exec, cancelled, 1)
	defer rt.Close()
	ring := newExecutedRing(8)

	rt.Submit(testDispatch("live", "noop"))
	<-started

	replies := handleTaskControl(&pb.ControlMessage{
		Body: &pb.ControlMessage_ProbeTaskState{ProbeTaskState: &pb.ProbeTaskState{TaskId: "live"}},
	}, ring, cancelled, rt)
	if len(replies) != 1 || replies[0].GetTaskStateReply().GetState() != pb.TargetTaskState_TARGET_TASK_STATE_RUNNING {
		t.Fatalf("probe running reply = %v, want RUNNING", replies)
	}

	replies = handleTaskControl(&pb.ControlMessage{
		Body: &pb.ControlMessage_CancelTask{CancelTask: &pb.CancelTask{TaskId: "live"}},
	}, ring, cancelled, rt)
	if len(replies) != 1 || !replies[0].GetTaskCancelled().GetCancelled() {
		t.Fatalf("cancel running reply = %v, want cancelled", replies)
	}
	waitFor(t, time.Second, "running task stopped", func() bool { return !rt.Active() })
	// A probe after cancellation is not active and not cached: the ring (not
	// the runtime) decides the final NEGATIVE answer.
	replies = handleTaskControl(&pb.ControlMessage{
		Body: &pb.ControlMessage_ProbeTaskState{ProbeTaskState: &pb.ProbeTaskState{TaskId: "live"}},
	}, ring, cancelled, rt)
	if got := replies[0].GetTaskStateReply().GetState(); got != pb.TargetTaskState_TARGET_TASK_STATE_NOT_RECEIVED {
		t.Fatalf("probe after cancel = %s, want NOT_RECEIVED", got)
	}
}
