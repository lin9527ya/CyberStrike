package main

import (
	"context"
	"errors"
	"sync"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

const (
	defaultMaxConcurrentTasks = 4
	maxConcurrentTasksCap     = 32
	maxQueuedTasks            = 32
	taskHardTimeoutCap        = 30 * time.Minute
)

// taskExecutor executes one capability. Implementations that wrap work that
// cannot be interrupted at the OS level (a COFF BOF call, a blocking FIFO
// open/read) must watch ctx and return as soon as it is done; the runtime
// reports CANCELLED/TIMEOUT even if a background goroutine still lingers.
type taskExecutor func(ctx context.Context, taskID, capabilityID string, params []byte) *pb.TaskResult

type taskEntryState int

const (
	taskEntryQueued taskEntryState = iota + 1
	taskEntryRunning
	taskEntryDone
)

type taskEntry struct {
	dispatch  *pb.TaskDispatch
	state     taskEntryState
	cancel    context.CancelFunc
	cancelled bool // operator Cancel won; drop the result and report cancelled
	aborted   bool // transport loss / shutdown won; drop the result
	boosted   bool // interactive_boost counted in rt.boosted until finish
}

// submitOutcome describes how Submit treated a TaskDispatch.
type submitOutcome int

const (
	submitQueued submitOutcome = iota
	submitDuplicate
	submitCancelled
	submitQueueFull
)

// cancelOutcome describes how Cancel classified a task ID.
type cancelOutcome int

const (
	// cancelNotReceived: the task never reached this runtime. It is remembered
	// so a late TaskDispatch is skipped, and the caller confirms cancellation.
	cancelNotReceived cancelOutcome = iota
	// cancelAccepted: the task was queued or running and its context has been
	// cancelled. The caller confirms cancellation; the final result is dropped.
	cancelAccepted
	// cancelAlreadyExecuted: the task already produced a result that is waiting
	// for the next poll. The caller must not claim cancellation; the result is
	// delivered and the server converges COMPLETED_AFTER_CANCEL.
	cancelAlreadyExecuted
)

// taskRuntime decouples capability execution from the Noise poll loop.
//
// The poll loop stays responsive to heartbeats and control frames (cancel,
// probe, endpoint update) while up to maxWorkers capabilities execute
// concurrently; completed results are handed back through Drain and wake the
// poll loop's idle sleep so they are reported on the next poll. All mutable
// state is guarded by mu; the executed ring stays owned by the poll loop.
type taskRuntime struct {
	exec       taskExecutor
	cancelled  *boundedIDSet
	parent     context.Context
	maxWorkers int
	queueLimit int
	hardLimit  time.Duration

	mu           sync.Mutex
	closed       bool
	running      int
	boosted      int
	queue        []string
	entries      map[string]*taskEntry
	done         []*pb.TaskResult
	doneMap      map[string]*pb.TaskResult
	wake         chan struct{}
	startLimiter *taskStartLimiter
	startTimer   *time.Timer
	now          func() time.Time
}

func newTaskRuntime(parent context.Context, exec taskExecutor, cancelled *boundedIDSet, maxWorkers int) *taskRuntime {
	if parent == nil {
		parent = context.Background()
	}
	if maxWorkers <= 0 {
		maxWorkers = defaultMaxConcurrentTasks
	}
	if maxWorkers > maxConcurrentTasksCap {
		maxWorkers = maxConcurrentTasksCap
	}
	if cancelled == nil {
		cancelled = newBoundedIDSet(256)
	}
	limiter := newTaskStartLimiter()
	rt := &taskRuntime{
		exec:         exec,
		cancelled:    cancelled,
		parent:       parent,
		maxWorkers:   maxWorkers,
		queueLimit:   maxQueuedTasks,
		hardLimit:    taskHardTimeoutCap,
		entries:      make(map[string]*taskEntry),
		doneMap:      make(map[string]*pb.TaskResult),
		wake:         make(chan struct{}, 1),
		startLimiter: limiter,
		now:          time.Now,
	}
	limiter.now = rt.now
	return rt
}

// Wake is signalled whenever a task finishes or the runtime is aborted so the
// poll loop can leave its sleep early.
func (rt *taskRuntime) Wake() <-chan struct{} { return rt.wake }

func (rt *taskRuntime) signal() {
	select {
	case rt.wake <- struct{}{}:
	default:
	}
}

// IsCancelled reports whether taskID was cancelled by the operator.
func (rt *taskRuntime) IsCancelled(taskID string) bool {
	return taskID != "" && rt.cancelled.Has(taskID)
}

// Active reports whether any task is queued or running.
func (rt *taskRuntime) Active() bool {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	return rt.running > 0 || len(rt.queue) > 0
}

// InteractiveBoosted reports whether any running task requested the short
// interactive poll cadence (requires_interactive_boost capability metadata).
func (rt *taskRuntime) InteractiveBoosted() bool {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	return rt.boosted > 0
}

// Snapshot returns current running and queued task counts for telemetry.
func (rt *taskRuntime) Snapshot() (running, queued int) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	return rt.running, len(rt.queue)
}

// SetTasksPerMin updates the task start rate limit. Zero disables pacing; a
// fresh bucket lets the next task start immediately.
func (rt *taskRuntime) SetTasksPerMin(perMin int) {
	rt.mu.Lock()
	if rt.startLimiter == nil {
		rt.startLimiter = newTaskStartLimiter()
	}
	rt.startLimiter.now = rt.now
	rt.startLimiter.set(perMin)
	rt.stopStartTimerLocked()
	rt.startNextLocked()
	rt.mu.Unlock()
	rt.signal()
}

// Submit schedules dispatch for execution without blocking the poll loop.
// When the queue is full it returns an immediate INTERNAL result; the poll
// loop must cache it in the executed ring and include it in the next bundle.
func (rt *taskRuntime) Submit(dispatch *pb.TaskDispatch) (submitOutcome, *pb.TaskResult) {
	if dispatch == nil || dispatch.GetTaskId() == "" {
		return submitDuplicate, nil
	}
	id := dispatch.GetTaskId()
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if rt.closed {
		return submitCancelled, nil
	}
	if rt.cancelled.Has(id) {
		return submitCancelled, nil
	}
	if _, exists := rt.entries[id]; exists {
		return submitDuplicate, nil
	}
	if len(rt.queue) >= rt.queueLimit {
		return submitQueueFull, &pb.TaskResult{
			TaskId: id, ErrorCode: pb.SemanticErrorCode_SEMANTIC_ERROR_CODE_INTERNAL,
			Detail: "task queue full", CompletedAt: timestamppb.Now(),
		}
	}
	entry := &taskEntry{dispatch: dispatch, state: taskEntryQueued}
	rt.entries[id] = entry
	rt.queue = append(rt.queue, id)
	rt.startNextLocked()
	return submitQueued, nil
}

func (rt *taskRuntime) startLocked(entry *taskEntry) {
	deadline := time.Now().Add(rt.hardLimit)
	if d := entry.dispatch.GetDeadline(); d != nil {
		if t := d.AsTime(); t.Before(deadline) {
			deadline = t
		}
	}
	ctx, cancel := context.WithDeadline(rt.parent, deadline)
	entry.state = taskEntryRunning
	entry.cancel = cancel
	if entry.dispatch.GetInteractiveBoost() {
		entry.boosted = true
		rt.boosted++
	}
	rt.running++
	go rt.run(ctx, entry)
}

func (rt *taskRuntime) run(ctx context.Context, entry *taskEntry) {
	defer entry.cancel()
	d := entry.dispatch
	var res *pb.TaskResult
	if ctx.Err() != nil {
		res = contextResult(d.GetTaskId(), ctx.Err())
	} else {
		res = rt.exec(ctx, d.GetTaskId(), d.GetCapabilityId(), d.GetParams())
		if res == nil {
			res = &pb.TaskResult{
				TaskId: d.GetTaskId(), ErrorCode: pb.SemanticErrorCode_SEMANTIC_ERROR_CODE_INTERNAL,
				Detail: "executor returned no result", CompletedAt: timestamppb.Now(),
			}
		}
		if res.GetTaskId() == "" {
			res.TaskId = d.GetTaskId()
		}
		if errors.Is(ctx.Err(), context.DeadlineExceeded) &&
			res.GetErrorCode() != pb.SemanticErrorCode_SEMANTIC_ERROR_CODE_TIMEOUT {
			detail := res.GetDetail()
			if detail == "" {
				detail = "task deadline exceeded"
			}
			res = &pb.TaskResult{
				TaskId: d.GetTaskId(), ErrorCode: pb.SemanticErrorCode_SEMANTIC_ERROR_CODE_TIMEOUT,
				Detail: detail, CompletedAt: timestamppb.Now(),
			}
		}
	}
	rt.finish(entry, res)
}

func (rt *taskRuntime) finish(entry *taskEntry, res *pb.TaskResult) {
	id := entry.dispatch.GetTaskId()
	rt.mu.Lock()
	drop := entry.cancelled || entry.aborted || rt.closed
	if rt.entries[id] == entry {
		if !drop && res != nil {
			entry.state = taskEntryDone
			rt.done = append(rt.done, res)
			rt.doneMap[id] = res
		} else {
			delete(rt.entries, id)
		}
	}
	rt.running--
	if rt.running < 0 {
		rt.running = 0
	}
	if entry.boosted {
		entry.boosted = false
		rt.boosted--
		if rt.boosted < 0 {
			rt.boosted = 0
		}
	}
	rt.startNextLocked()
	rt.mu.Unlock()
	rt.signal()
}

func (rt *taskRuntime) startNextLocked() {
	if rt.closed {
		return
	}
	for rt.running < rt.maxWorkers && len(rt.queue) > 0 {
		id := rt.queue[0]
		entry := rt.entries[id]
		if entry == nil || entry.state != taskEntryQueued || entry.cancelled || entry.aborted {
			rt.queue = rt.queue[1:]
			continue
		}
		if rt.startLimiter != nil {
			ok, wait := rt.startLimiter.allow(rt.now())
			if !ok {
				rt.scheduleStartLocked(wait)
				return
			}
		}
		rt.queue = rt.queue[1:]
		rt.startLocked(entry)
	}
}

// scheduleStartLocked arranges a wakeup when the task-start rate limiter has
// refilled one token. The poll loop remains unblocked in the meantime.
func (rt *taskRuntime) scheduleStartLocked(wait time.Duration) {
	if rt.closed || rt.startTimer != nil {
		return
	}
	if wait <= 0 {
		wait = 10 * time.Millisecond
	}
	rt.startTimer = time.AfterFunc(wait, func() {
		rt.mu.Lock()
		rt.startTimer = nil
		rt.startNextLocked()
		rt.mu.Unlock()
		rt.signal()
	})
}

func (rt *taskRuntime) stopStartTimerLocked() {
	if rt.startTimer != nil {
		rt.startTimer.Stop()
		rt.startTimer = nil
	}
}

// Drain returns and forgets all completed results (FIFO completion order).
func (rt *taskRuntime) Drain() []*pb.TaskResult {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if len(rt.done) == 0 {
		return nil
	}
	out := rt.done
	rt.done = nil
	for _, res := range out {
		delete(rt.doneMap, res.GetTaskId())
		if entry, ok := rt.entries[res.GetTaskId()]; ok && entry.state == taskEntryDone {
			delete(rt.entries, res.GetTaskId())
		}
	}
	return out
}

// Cancel classifies taskID against the runtime. The executed ring is checked
// by the caller first (it holds results older than this runtime).
func (rt *taskRuntime) Cancel(taskID string) cancelOutcome {
	if taskID == "" {
		return cancelNotReceived
	}
	rt.mu.Lock()
	defer rt.mu.Unlock()
	entry, ok := rt.entries[taskID]
	if !ok {
		rt.cancelled.Add(taskID)
		return cancelNotReceived
	}
	switch entry.state {
	case taskEntryQueued:
		entry.cancelled = true
		rt.removeQueuedLocked(taskID)
		delete(rt.entries, taskID)
		rt.cancelled.Add(taskID)
		return cancelAccepted
	case taskEntryRunning:
		entry.cancelled = true
		if entry.cancel != nil {
			entry.cancel()
		}
		rt.cancelled.Add(taskID)
		return cancelAccepted
	case taskEntryDone:
		return cancelAlreadyExecuted
	}
	return cancelNotReceived
}

func (rt *taskRuntime) removeQueuedLocked(taskID string) {
	for i, id := range rt.queue {
		if id == taskID {
			rt.queue = append(rt.queue[:i], rt.queue[i+1:]...)
			return
		}
	}
}

// Probe reports whether taskID is currently queued/running, or returns a
// completed result that has not been drained yet.
func (rt *taskRuntime) Probe(taskID string) (active bool, cached *pb.TaskResult) {
	if taskID == "" {
		return false, nil
	}
	rt.mu.Lock()
	defer rt.mu.Unlock()
	entry, ok := rt.entries[taskID]
	if !ok {
		return false, nil
	}
	switch entry.state {
	case taskEntryQueued, taskEntryRunning:
		return true, nil
	case taskEntryDone:
		return false, rt.doneMap[taskID]
	}
	return false, nil
}

// AbortAll stops every queued and running task without marking them
// operator-cancelled. Called on transport loss: the Teamserver reconciles the
// tasks through probing and redelivery per their delivery semantics.
func (rt *taskRuntime) AbortAll() {
	rt.mu.Lock()
	for id, entry := range rt.entries {
		switch entry.state {
		case taskEntryQueued:
			entry.aborted = true
			delete(rt.entries, id)
		case taskEntryRunning:
			entry.aborted = true
			if entry.cancel != nil {
				entry.cancel()
			}
			// Remove immediately so a redispatch with the same ID after the
			// re-handshake is not treated as a duplicate of the aborted run.
			delete(rt.entries, id)
		}
	}
	rt.queue = nil
	rt.stopStartTimerLocked()
	rt.mu.Unlock()
	rt.signal()
}

// Close permanently stops the runtime; in-flight results are dropped.
func (rt *taskRuntime) Close() {
	rt.mu.Lock()
	rt.closed = true
	rt.queue = nil
	rt.stopStartTimerLocked()
	for _, entry := range rt.entries {
		if entry.state == taskEntryRunning {
			entry.aborted = true
			if entry.cancel != nil {
				entry.cancel()
			}
		}
	}
	rt.mu.Unlock()
	rt.signal()
}

func contextResult(taskID string, err error) *pb.TaskResult {
	code := pb.SemanticErrorCode_SEMANTIC_ERROR_CODE_CANCELLED
	detail := "task cancelled"
	if errors.Is(err, context.DeadlineExceeded) {
		code = pb.SemanticErrorCode_SEMANTIC_ERROR_CODE_TIMEOUT
		detail = "task deadline exceeded"
	}
	return &pb.TaskResult{
		TaskId: taskID, ErrorCode: code, Detail: detail, CompletedAt: timestamppb.Now(),
	}
}
