package main

import (
	"sync"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

// boundedIDSet remembers a bounded number of task IDs in insertion order.
// It is used for tasks the Teamserver cancelled before this implant ever
// executed them, so a late TaskDispatch for the same ID is suppressed.
type boundedIDSet struct {
	mu    sync.Mutex
	limit int
	order []string
	set   map[string]struct{}
}

func newBoundedIDSet(limit int) *boundedIDSet {
	if limit <= 0 {
		limit = 256
	}
	return &boundedIDSet{limit: limit, set: make(map[string]struct{})}
}

func (s *boundedIDSet) Add(id string) {
	if id == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.set[id]; exists {
		return
	}
	if len(s.order) >= s.limit {
		delete(s.set, s.order[0])
		s.order = s.order[1:]
	}
	s.order = append(s.order, id)
	s.set[id] = struct{}{}
}

func (s *boundedIDSet) Has(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.set[id]
	return ok
}

// handleTaskControl answers the task-lifecycle control frames that require a
// target-side reply: CancelTask and ProbeTaskState. UpdateEndpoints and other
// control messages are handled by the caller.
//
// When rt is non-nil the runtime is consulted for tasks that are queued,
// running or finished-but-not-yet-drained:
//
//   - CancelTask for a task already in the executed ring or finished in the
//     runtime: nothing to confirm. The cached result is (re)sent in the same
//     or the next poll bundle and the Teamserver converges the task to
//     COMPLETED_AFTER_CANCEL.
//   - CancelTask for a queued/running task: its context is cancelled, the
//     final result is dropped and cancellation is confirmed (the Teamserver
//     converges CANCELLED_ON_TARGET).
//   - CancelTask for a task never received here: remember the ID (a later
//     dispatch for it is skipped) and confirm cancellation.
//   - ProbeTaskState: report RUNNING for queued/running tasks,
//     ALREADY_EXECUTED with a cached/finished result, UNKNOWN_EVICTED for a
//     task that fell out of the ring, else NOT_RECEIVED.
func handleTaskControl(cm *pb.ControlMessage, ring *executedRing, cancelled *boundedIDSet, rt *taskRuntime) []*pb.ControlMessage {
	if cm == nil || ring == nil {
		return nil
	}
	if cancel := cm.GetCancelTask(); cancel != nil {
		taskID := cancel.GetTaskId()
		if taskID == "" {
			return nil
		}
		if ring.Get(taskID) != nil {
			return nil
		}
		outcome := cancelNotReceived
		if rt != nil {
			outcome = rt.Cancel(taskID)
		} else if cancelled != nil {
			cancelled.Add(taskID)
		}
		if outcome == cancelAlreadyExecuted {
			return nil
		}
		return []*pb.ControlMessage{{
			Body: &pb.ControlMessage_TaskCancelled{
				TaskCancelled: &pb.TaskCancelled{TaskId: taskID, Cancelled: true},
			},
		}}
	}
	if probe := cm.GetProbeTaskState(); probe != nil {
		taskID := probe.GetTaskId()
		if taskID == "" {
			return nil
		}
		reply := &pb.TaskStateReply{TaskId: taskID}
		if rt != nil {
			if active, cached := rt.Probe(taskID); active || cached != nil {
				if active {
					reply.State = pb.TargetTaskState_TARGET_TASK_STATE_RUNNING
				} else {
					reply.State = pb.TargetTaskState_TARGET_TASK_STATE_ALREADY_EXECUTED
					reply.CachedResult = cached
				}
				return []*pb.ControlMessage{{
					Body: &pb.ControlMessage_TaskStateReply{TaskStateReply: reply},
				}}
			}
		}
		res, evicted := ring.Probe(taskID)
		switch {
		case res != nil:
			reply.State = pb.TargetTaskState_TARGET_TASK_STATE_ALREADY_EXECUTED
			reply.CachedResult = res
		case evicted:
			reply.State = pb.TargetTaskState_TARGET_TASK_STATE_UNKNOWN_EVICTED
		default:
			reply.State = pb.TargetTaskState_TARGET_TASK_STATE_NOT_RECEIVED
		}
		return []*pb.ControlMessage{{
			Body: &pb.ControlMessage_TaskStateReply{TaskStateReply: reply},
		}}
	}
	return nil
}
