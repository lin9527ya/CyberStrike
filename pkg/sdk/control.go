package sdk

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/id"
)

// CreateTaskInput describes a governed task submission. ParamsJSON defaults to
// "{}"; IdempotencyKey and TraceID are generated when empty.
type CreateTaskInput struct {
	SessionID      string
	CapabilityID   string
	ParamsJSON     []byte
	IdempotencyKey string
	TraceID        string
	EnvelopeID     string
	Force          bool
	FencingToken   uint64
}

// WaitOptions controls polling waits.
type WaitOptions struct {
	Interval time.Duration
	Timeout  time.Duration
	// FailOnNonCommitted returns a *TaskError when a terminal task did not end
	// in TASK_STATE_COMMITTED (for example REJECTED_POLICY or PENDING_APPROVAL
	// is not terminal and will keep waiting until Timeout/ctx).
	FailOnNonCommitted bool
}

// TaskError reports a terminal task that did not commit.
type TaskError struct {
	Task *pb.Task
}

func (e *TaskError) Error() string {
	if e == nil || e.Task == nil {
		return "sdk: task failed"
	}
	t := e.Task
	detail := strings.TrimSpace(t.GetErrorDetail())
	if detail == "" {
		return fmt.Sprintf("sdk: task %s ended in %s (%s)", t.GetTaskId(), t.GetState(), t.GetErrorCode())
	}
	return fmt.Sprintf("sdk: task %s ended in %s (%s): %s", t.GetTaskId(), t.GetState(), t.GetErrorCode(), detail)
}

// IsTerminalState reports whether a task state is final.
func IsTerminalState(s pb.TaskState) bool {
	switch s {
	case pb.TaskState_TASK_STATE_COMMITTED,
		pb.TaskState_TASK_STATE_REJECTED_POLICY,
		pb.TaskState_TASK_STATE_REJECTED_HUMAN,
		pb.TaskState_TASK_STATE_INVALIDATED_STALE,
		pb.TaskState_TASK_STATE_CANCELLED_LOCAL,
		pb.TaskState_TASK_STATE_EXPIRED_TTL,
		pb.TaskState_TASK_STATE_UNCERTAIN_MANUAL_CHECK,
		pb.TaskState_TASK_STATE_CANCELLED_ON_TARGET,
		pb.TaskState_TASK_STATE_COMPLETED_AFTER_CANCEL,
		pb.TaskState_TASK_STATE_FAILED,
		pb.TaskState_TASK_STATE_CANCELLED_PREEMPTED,
		pb.TaskState_TASK_STATE_UNCERTAIN_SESSION_LOST:
		return true
	default:
		return false
	}
}

func (c *Client) ServerInfo(ctx context.Context) (*pb.GetServerInfoResponse, error) {
	return c.raw.GetServerInfo(c.WithAuth(ctx), &pb.GetServerInfoRequest{})
}

func (c *Client) ListSessions(ctx context.Context, includeClosed bool) ([]*pb.SessionSummary, error) {
	resp, err := c.raw.ListSessions(c.WithAuth(ctx), &pb.ListSessionsRequest{IncludeClosed: includeClosed})
	if err != nil {
		return nil, err
	}
	return resp.GetSessions(), nil
}

func (c *Client) ListTasks(ctx context.Context, sessionID string, limit uint32) ([]*pb.Task, error) {
	resp, err := c.raw.ListTasks(c.WithAuth(ctx), &pb.ListTasksRequest{SessionId: sessionID, Limit: limit})
	if err != nil {
		return nil, err
	}
	return resp.GetTasks(), nil
}

func (c *Client) GetTask(ctx context.Context, taskID string) (*pb.Task, error) {
	resp, err := c.raw.GetTask(c.WithAuth(ctx), &pb.GetTaskRequest{TaskId: taskID})
	if err != nil {
		return nil, err
	}
	return resp.GetTask(), nil
}

func (c *Client) ListCapabilities(ctx context.Context) ([]*pb.CapabilityInfo, error) {
	resp, err := c.raw.ListCapabilities(c.WithAuth(ctx), &pb.ListCapabilitiesRequest{})
	if err != nil {
		return nil, err
	}
	return resp.GetCapabilities(), nil
}

func (c *Client) ListApprovals(ctx context.Context, includeDecided bool) ([]*pb.Approval, error) {
	resp, err := c.raw.ListApprovals(c.WithAuth(ctx), &pb.ListApprovalsRequest{IncludeDecided: includeDecided})
	if err != nil {
		return nil, err
	}
	return resp.GetApprovals(), nil
}

func (c *Client) DecideApproval(ctx context.Context, taskID string, approve bool, reason string) (*pb.Task, error) {
	resp, err := c.raw.DecideApproval(c.WithAuth(ctx), &pb.DecideApprovalRequest{TaskId: taskID, Approve: approve, Reason: reason})
	if err != nil {
		return nil, err
	}
	return resp.GetTask(), nil
}

func (c *Client) CreateTask(ctx context.Context, in CreateTaskInput) (*pb.Task, error) {
	if strings.TrimSpace(in.SessionID) == "" || strings.TrimSpace(in.CapabilityID) == "" {
		return nil, errors.New("sdk: session_id and capability_id are required")
	}
	params := in.ParamsJSON
	if len(params) == 0 {
		params = []byte("{}")
	}
	idem := strings.TrimSpace(in.IdempotencyKey)
	if idem == "" {
		idem = id.New()
	}
	trace := strings.TrimSpace(in.TraceID)
	if trace == "" {
		trace = id.New()
	}
	resp, err := c.raw.CreateTask(c.WithAuth(ctx), &pb.CreateTaskRequest{
		SessionId: in.SessionID, CapabilityId: in.CapabilityID, ParamsJson: params,
		IdempotencyKey: idem, TraceId: trace, Force: in.Force, EnvelopeId: in.EnvelopeID,
		FencingToken: in.FencingToken,
	})
	if err != nil {
		return nil, err
	}
	return resp.GetTask(), nil
}

func (c *Client) CancelTask(ctx context.Context, taskID, reason string) (*pb.Task, error) {
	resp, err := c.raw.CancelTask(c.WithAuth(ctx), &pb.CancelTaskRequest{TaskId: taskID, Reason: reason})
	if err != nil {
		return nil, err
	}
	return resp.GetTask(), nil
}

func (c *Client) CancelSessionTasks(ctx context.Context, sessionID string, cascade bool, reason string) ([]string, []*pb.Task, error) {
	resp, err := c.raw.CancelSessionTasks(c.WithAuth(ctx), &pb.CancelSessionTasksRequest{
		SessionId: sessionID, Cascade: cascade, Reason: reason,
	})
	if err != nil {
		return nil, nil, err
	}
	return resp.GetSessionIds(), resp.GetTasks(), nil
}

func (c *Client) ListEvents(ctx context.Context, sinceSeq uint64, limit uint32) ([]*pb.Event, error) {
	resp, err := c.raw.ListEvents(c.WithAuth(ctx), &pb.ListEventsRequest{SinceSeq: sinceSeq, Limit: limit})
	if err != nil {
		return nil, err
	}
	return resp.GetEvents(), nil
}

func (c *Client) GetArtifact(ctx context.Context, artifactID string) (*pb.GetArtifactResponse, error) {
	return c.raw.GetArtifact(c.WithAuth(ctx), &pb.GetArtifactRequest{ArtifactId: artifactID})
}

func (c *Client) GetTrace(ctx context.Context, traceID string) (*pb.GetTraceResponse, error) {
	return c.raw.GetTrace(c.WithAuth(ctx), &pb.GetTraceRequest{TraceId: traceID})
}

// WaitTask polls GetTask until a terminal state, opts.Timeout, or ctx done.
// On cancellation it returns the last observed task (if any) and ctx.Err().
func (c *Client) WaitTask(ctx context.Context, taskID string, opts WaitOptions) (*pb.Task, error) {
	if strings.TrimSpace(taskID) == "" {
		return nil, errors.New("sdk: task_id required")
	}
	interval := opts.Interval
	if interval <= 0 {
		interval = 250 * time.Millisecond
	}
	if opts.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, opts.Timeout)
		defer cancel()
	}
	var last *pb.Task
	for {
		task, err := c.GetTask(ctx, taskID)
		if err != nil {
			if last != nil && ctx.Err() != nil {
				return last, ctx.Err()
			}
			return last, err
		}
		last = task
		if IsTerminalState(task.GetState()) {
			if opts.FailOnNonCommitted && task.GetState() != pb.TaskState_TASK_STATE_COMMITTED {
				return task, &TaskError{Task: task}
			}
			return task, nil
		}
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return last, ctx.Err()
		case <-timer.C:
		}
	}
}

// RunTask submits a task and waits for a terminal state.
func (c *Client) RunTask(ctx context.Context, in CreateTaskInput, opts WaitOptions) (*pb.Task, error) {
	created, err := c.CreateTask(ctx, in)
	if err != nil {
		return nil, err
	}
	if IsTerminalState(created.GetState()) {
		if opts.FailOnNonCommitted && created.GetState() != pb.TaskState_TASK_STATE_COMMITTED {
			return created, &TaskError{Task: created}
		}
		return created, nil
	}
	return c.WaitTask(ctx, created.GetTaskId(), opts)
}

// IsNotFound / IsPermissionDenied are small status helpers for callers.
func IsNotFound(err error) bool         { return status.Code(err) == codes.NotFound }
func IsPermissionDenied(err error) bool { return status.Code(err) == codes.PermissionDenied }
func IsUnauthenticated(err error) bool  { return status.Code(err) == codes.Unauthenticated }
