package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/id"
	"github.com/cyberstrike/cyberstrike/internal/store"
)

// P0/M12 unified long-running job registry.
//
// Jobs are session-bound interactive/stream operations that outlive a single
// unary RPC: human PTY streams and forward/reverse port-forward tunnels. The
// registry provides stable ids, bounded per-session concurrency, state
// transitions, cancellation and audit/outbox records. Task execution remains
// in the persistent task ledger; blob transfers remain in blobxfer.
const (
	jobKindPTY           = "pty"
	jobKindTunnelForward = "tunnel_forward"
	jobKindTunnelReverse = "tunnel_reverse"
	jobKindBofAsync      = "bof_async"

	jobStateRunning    = "RUNNING"
	jobStateCancelling = "CANCELLING"
	jobStateCompleted  = "COMPLETED"
	jobStateCancelled  = "CANCELLED"
	jobStateFailed     = "FAILED"

	jobMaxPerSession = 32
	jobMaxFinished   = 128
	jobListHardLimit = 500
)

var errJobLimit = errors.New("too many active jobs for session")

type jobSpec struct {
	JobID      string
	Kind       string
	SessionID  string
	VRFID      string
	Summary    string
	Operator   string
	Target     string
	TraceID    string
	ParamsJSON string
	Cancel     func(reason string) error
	// DeadlineAt optionally bounds how long an active job may remain without
	// a terminal update (used by async BOF deadline reconciliation).
	DeadlineAt time.Time
}

type jobRecord struct {
	jobID      string
	kind       string
	sessionID  string
	vrfID      string
	summary    string
	operator   string
	target     string
	traceID    string
	paramsJSON string
	startedAt  time.Time
	deadlineAt time.Time
	cancelable bool
	cancel     func(reason string) error

	mu         sync.Mutex
	state      string
	errorMsg   string
	updatedAt  time.Time
	finishedAt time.Time
	bytesIn    uint64
	bytesOut   uint64
	// outputCursor tracks the next un-emitted async BOF output byte offset.
	outputCursor uint64
}

func (j *jobRecord) snapshot() *pb.Job {
	if j == nil {
		return nil
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	out := &pb.Job{
		JobId: j.jobID, Kind: j.kind, SessionId: j.sessionID, VrfId: j.vrfID,
		State: j.state, Summary: j.summary, Operator: j.operator, Target: j.target,
		TraceId: j.traceID, StartedAt: timestamppb.New(j.startedAt),
		UpdatedAt: timestamppb.New(j.updatedAt), BytesIn: j.bytesIn, BytesOut: j.bytesOut,
		Cancelable: j.cancelable && (j.state == jobStateRunning || j.state == jobStateCancelling),
		Error:      j.errorMsg, ParamsJson: j.paramsJSON,
	}
	if !j.finishedAt.IsZero() {
		out.FinishedAt = timestamppb.New(j.finishedAt)
	}
	return out
}

func (j *jobRecord) addBytes(in, out uint64) {
	if j == nil {
		return
	}
	j.mu.Lock()
	j.bytesIn += in
	j.bytesOut += out
	j.updatedAt = time.Now().UTC()
	j.mu.Unlock()
}

type jobManager struct {
	app      *App
	mu       sync.Mutex
	active   map[string]*jobRecord
	finished []*jobRecord
	now      func() time.Time
}

func newJobManager(app *App) *jobManager {
	return &jobManager{app: app, active: make(map[string]*jobRecord), now: func() time.Time { return time.Now().UTC() }}
}

func (a *App) jobManager() *jobManager {
	if a == nil {
		return nil
	}
	a.jobsOnce.Do(func() {
		if a.jobs == nil {
			a.jobs = newJobManager(a)
		}
	})
	return a.jobs
}

func (m *jobManager) register(spec jobSpec) (*jobRecord, error) {
	if m == nil {
		return nil, errors.New("job manager unavailable")
	}
	spec.SessionID = strings.TrimSpace(spec.SessionID)
	if spec.SessionID == "" {
		return nil, errors.New("job: session_id required")
	}
	spec.Kind = strings.TrimSpace(spec.Kind)
	switch spec.Kind {
	case jobKindPTY, jobKindTunnelForward, jobKindTunnelReverse, jobKindBofAsync:
	default:
		return nil, fmt.Errorf("job: unsupported kind %q", spec.Kind)
	}
	now := m.now()
	m.mu.Lock()
	defer m.mu.Unlock()
	count := 0
	for _, rec := range m.active {
		if rec.sessionID == spec.SessionID {
			count++
		}
	}
	if count >= jobMaxPerSession {
		return nil, fmt.Errorf("%w (limit %d)", errJobLimit, jobMaxPerSession)
	}
	jobID := strings.TrimSpace(spec.JobID)
	if jobID == "" {
		jobID = id.New()
	}
	if _, exists := m.active[jobID]; exists {
		return nil, fmt.Errorf("job: duplicate job_id %q", jobID)
	}
	traceID := strings.TrimSpace(spec.TraceID)
	if traceID == "" {
		traceID = id.New()
	}
	rec := &jobRecord{
		jobID: jobID, kind: spec.Kind, sessionID: spec.SessionID, vrfID: strings.TrimSpace(spec.VRFID),
		summary: spec.Summary, operator: spec.Operator, target: spec.Target,
		traceID: traceID, paramsJSON: spec.ParamsJSON, startedAt: now,
		deadlineAt: spec.DeadlineAt.UTC(),
		state:      jobStateRunning, updatedAt: now, cancelable: spec.Cancel != nil, cancel: spec.Cancel,
	}
	m.active[jobID] = rec
	return rec, nil
}

// finish transitions an active job to a terminal state. It returns the record
// and whether this call performed the transition (false if already finished).
func (m *jobManager) finish(jobID, state, errMsg string) (*jobRecord, bool) {
	if m == nil || jobID == "" {
		return nil, false
	}
	now := m.now()
	m.mu.Lock()
	rec := m.active[jobID]
	if rec == nil {
		// Already finished: return the historical record when present.
		for i := len(m.finished) - 1; i >= 0; i-- {
			if m.finished[i].jobID == jobID {
				rec = m.finished[i]
				break
			}
		}
		m.mu.Unlock()
		return rec, false
	}
	delete(m.active, jobID)
	rec.mu.Lock()
	rec.state = state
	rec.errorMsg = errMsg
	rec.updatedAt = now
	rec.finishedAt = now
	rec.mu.Unlock()
	m.finished = append(m.finished, rec)
	if len(m.finished) > jobMaxFinished {
		m.finished = m.finished[len(m.finished)-jobMaxFinished:]
	}
	m.mu.Unlock()
	return rec, true
}

// isActive reports whether jobID is still in the active map.
func (m *jobManager) isActive(jobID string) bool {
	if m == nil || jobID == "" {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.active[jobID]
	return ok
}

// cancel marks the job CANCELLING and invokes its cancel function without
// holding the manager lock (the callback may synchronously finish the job).
func (m *jobManager) cancel(jobID, reason string) (*jobRecord, error) {
	if m == nil {
		return nil, errors.New("job manager unavailable")
	}
	m.mu.Lock()
	rec := m.active[jobID]
	m.mu.Unlock()
	if rec == nil {
		return nil, sql.ErrNoRows
	}
	rec.mu.Lock()
	if rec.state != jobStateRunning {
		state := rec.state
		rec.mu.Unlock()
		return rec, fmt.Errorf("job is %s", state)
	}
	if !rec.cancelable || rec.cancel == nil {
		rec.mu.Unlock()
		return rec, errors.New("job is not cancelable")
	}
	rec.state = jobStateCancelling
	rec.updatedAt = m.now()
	cancelFn := rec.cancel
	rec.mu.Unlock()
	if err := cancelFn(strings.TrimSpace(reason)); err != nil {
		rec.mu.Lock()
		rec.state = jobStateRunning
		rec.updatedAt = m.now()
		rec.mu.Unlock()
		return rec, fmt.Errorf("cancel job: %w", err)
	}
	return rec, nil
}

func (m *jobManager) addBytes(jobID string, in, out uint64) {
	if m == nil || jobID == "" {
		return
	}
	m.mu.Lock()
	rec := m.active[jobID]
	m.mu.Unlock()
	rec.addBytes(in, out)
}

// removeFinished drops any loaded/persisted historical record for jobID so a
// recovering active job with the same id does not create duplicates.
func (m *jobManager) removeFinished(jobID string) {
	if m == nil || jobID == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	out := m.finished[:0]
	for _, rec := range m.finished {
		if rec.jobID != jobID {
			out = append(out, rec)
		}
	}
	m.finished = out
}

// setBytesOut records a cumulative output byte counter (e.g. async BOF
// output_bytes) for an active job, ignoring stale smaller values.
func (m *jobManager) setBytesOut(jobID string, total uint64) {
	if m == nil || jobID == "" {
		return
	}
	m.mu.Lock()
	rec := m.active[jobID]
	m.mu.Unlock()
	if rec == nil {
		return
	}
	rec.mu.Lock()
	if total > rec.bytesOut {
		rec.bytesOut = total
	}
	rec.updatedAt = m.now()
	rec.mu.Unlock()
}

// expiredBofAsync returns active bof_async jobs whose deadline (plus grace)
// has passed. Callers finish them via finishJob (idempotent).
func (m *jobManager) expiredBofAsync(now time.Time, grace time.Duration) []*jobRecord {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []*jobRecord
	for _, rec := range m.active {
		if rec.kind != jobKindBofAsync || rec.deadlineAt.IsZero() {
			continue
		}
		if !now.Before(rec.deadlineAt.Add(grace)) {
			out = append(out, rec)
		}
	}
	return out
}

func (m *jobManager) get(jobID string) *jobRecord {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if rec := m.active[jobID]; rec != nil {
		return rec
	}
	for i := len(m.finished) - 1; i >= 0; i-- {
		if m.finished[i].jobID == jobID {
			return m.finished[i]
		}
	}
	return nil
}

func (m *jobManager) list(sessionID, kind string, includeFinished bool, limit uint32) []*jobRecord {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	out := make([]*jobRecord, 0, len(m.active))
	for _, rec := range m.active {
		out = append(out, rec)
	}
	if includeFinished {
		out = append(out, m.finished...)
	}
	m.mu.Unlock()
	filtered := out[:0]
	for _, rec := range out {
		if sessionID != "" && rec.sessionID != sessionID {
			continue
		}
		if kind != "" && rec.kind != kind {
			continue
		}
		filtered = append(filtered, rec)
	}
	sort.Slice(filtered, func(i, j int) bool {
		si, sj := filtered[i].startedAt, filtered[j].startedAt
		if si.Equal(sj) {
			return filtered[i].jobID > filtered[j].jobID
		}
		return si.After(sj)
	})
	if limit == 0 {
		limit = 100
	}
	if limit > jobListHardLimit {
		limit = jobListHardLimit
	}
	if len(filtered) > int(limit) {
		filtered = filtered[:limit]
	}
	return filtered
}

func (m *jobManager) shutdown(reason string) {
	if m == nil {
		return
	}
	m.mu.Lock()
	active := make([]*jobRecord, 0, len(m.active))
	for _, rec := range m.active {
		active = append(active, rec)
	}
	m.mu.Unlock()
	for _, rec := range active {
		m.finish(rec.jobID, jobStateCancelled, reason)
	}
}

func (a *App) registerJob(ctx context.Context, spec jobSpec) (*jobRecord, error) {
	if a == nil {
		return nil, errors.New("app unavailable")
	}
	rec, err := a.jobManager().register(spec)
	if err != nil {
		return nil, err
	}
	detail, _ := json.Marshal(map[string]any{
		"job_id": rec.jobID, "kind": rec.kind, "session_id": rec.sessionID,
		"operator": rec.operator, "target": rec.target, "summary": rec.summary,
	})
	if err := a.store.Write(ctx, func(tx *sql.Tx) error {
		if _, err := store.AppendOutbox(ctx, tx, "job.opened", "job", rec.jobID, rec.traceID, detail, rec.startedAt.UnixMilli()); err != nil {
			return err
		}
		if err := store.AppendAudit(ctx, tx, rec.traceID, "HUMAN", rec.operator, "job.open", "job", rec.jobID, detail, rec.startedAt.UnixMilli()); err != nil {
			return err
		}
		if rec.kind == jobKindBofAsync {
			var deadlineMS int64
			if !rec.deadlineAt.IsZero() {
				deadlineMS = rec.deadlineAt.UnixMilli()
			}
			if _, err := tx.ExecContext(ctx, `
INSERT INTO async_bof_jobs (job_id, session_id, vrf_id, entry, state, operator, trace_id,
 output_bytes, error, started_at, updated_at, finished_at, deadline_at, params_json)
VALUES (?, ?, ?, ?, ?, ?, ?, 0, '', ?, ?, 0, ?, ?)
ON CONFLICT(job_id) DO UPDATE SET
 session_id = excluded.session_id, vrf_id = excluded.vrf_id, entry = excluded.entry,
 state = excluded.state, operator = excluded.operator, trace_id = excluded.trace_id,
 output_bytes = 0, error = '', started_at = excluded.started_at, updated_at = excluded.updated_at,
 finished_at = 0, deadline_at = excluded.deadline_at, params_json = excluded.params_json`,
				rec.jobID, rec.sessionID, rec.vrfID, rec.target, rec.state, rec.operator, rec.traceID,
				rec.startedAt.UnixMilli(), rec.startedAt.UnixMilli(), deadlineMS, rec.paramsJSON); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		a.jobManager().finish(rec.jobID, jobStateFailed, err.Error())
		return nil, err
	}
	return rec, nil
}

func (a *App) finishJob(jobID, state, errMsg string) bool {
	if a == nil || jobID == "" {
		return false
	}
	rec, newlyFinished := a.jobManager().finish(jobID, state, errMsg)
	if rec == nil || !newlyFinished || a.store == nil {
		return false
	}
	detail, _ := json.Marshal(map[string]any{
		"job_id": rec.jobID, "kind": rec.kind, "session_id": rec.sessionID,
		"state": state, "error": errMsg, "bytes_in": rec.snapshot().GetBytesIn(),
		"bytes_out": rec.snapshot().GetBytesOut(),
	})
	now := rec.snapshot().GetUpdatedAt().AsTime()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := a.store.Write(ctx, func(tx *sql.Tx) error {
		if _, err := store.AppendOutbox(ctx, tx, "job.closed", "job", rec.jobID, rec.traceID, detail, now.UnixMilli()); err != nil {
			return err
		}
		if err := store.AppendAudit(ctx, tx, rec.traceID, "HUMAN", rec.operator, "job.close", "job", rec.jobID, detail, now.UnixMilli()); err != nil {
			return err
		}
		if rec.kind == jobKindBofAsync {
			if _, err := tx.ExecContext(ctx, `
UPDATE async_bof_jobs SET state = ?, error = ?, output_bytes = ?, updated_at = ?, finished_at = ?
WHERE job_id = ?`, state, errMsg, rec.snapshot().GetBytesOut(), now.UnixMilli(), now.UnixMilli(), rec.jobID); err != nil {
				return err
			}
		}
		return nil
	}); err != nil && a.logger != nil {
		a.logger.Warn("job close audit failed", "job_id", jobID, "err", err)
	}
	return true
}

func (a *App) addJobBytes(jobID string, in, out uint64) {
	if a == nil || a.jobs == nil || jobID == "" {
		return
	}
	a.jobs.addBytes(jobID, in, out)
}

// ListJobs returns active jobs (or recent history when include_finished is
// set) filtered by project scope for scoped operator accounts.
func (c *ControlServer) ListJobs(ctx context.Context, req *pb.ListJobsRequest) (*pb.ListJobsResponse, error) {
	if _, err := c.auth(ctx); err != nil {
		return nil, err
	}
	records := c.app.jobManager().list(strings.TrimSpace(req.GetSessionId()),
		strings.TrimSpace(req.GetKind()), req.GetIncludeFinished(), req.GetLimit())
	resp := &pb.ListJobsResponse{}
	for _, rec := range records {
		if rec.vrfID != "" && !c.projectAllowed(ctx, rec.vrfID) {
			continue
		}
		resp.Jobs = append(resp.Jobs, rec.snapshot())
	}
	return resp, nil
}

// CancelJob cancels one active, cancelable job (PTY stream or tunnel RPC).
func (c *ControlServer) CancelJob(ctx context.Context, req *pb.CancelJobRequest) (*pb.CancelJobResponse, error) {
	operator, err := c.auth(ctx)
	if err != nil {
		return nil, err
	}
	jobID := strings.TrimSpace(req.GetJobId())
	if jobID == "" {
		return nil, status.Error(codes.InvalidArgument, "job_id required")
	}
	rec := c.app.jobManager().get(jobID)
	if rec == nil {
		return nil, status.Error(codes.NotFound, "job not found")
	}
	if rec.vrfID != "" {
		if err := c.requireProjectAccess(ctx, rec.vrfID); err != nil {
			return nil, err
		}
	}
	if err := c.requireSessionAccess(ctx, rec.sessionID); err != nil {
		return nil, err
	}
	if snap := rec.snapshot(); snap.GetState() != jobStateRunning {
		return nil, status.Errorf(codes.FailedPrecondition, "job is %s", snap.GetState())
	}
	reason := strings.TrimSpace(req.GetReason())
	if reason == "" {
		reason = "operator_cancel"
	}
	if reason != "operator_cancel" && reason != "operator_reset" {
		reason = "operator_cancel"
	}
	cancelled, err := c.app.jobManager().cancel(jobID, reason)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, status.Error(codes.FailedPrecondition, "job already finished")
		}
		return nil, status.Error(codes.FailedPrecondition, err.Error())
	}
	detail, _ := json.Marshal(map[string]any{
		"job_id": jobID, "kind": rec.kind, "session_id": rec.sessionID,
		"operator": operator, "reason": reason,
	})
	now := c.now()
	if err := c.app.store.Write(ctx, func(tx *sql.Tx) error {
		if _, err := store.AppendOutbox(ctx, tx, "job.canceled", "job", jobID, rec.traceID, detail, now.UnixMilli()); err != nil {
			return err
		}
		return store.AppendAudit(ctx, tx, rec.traceID, "HUMAN", operator, "job.cancel", "job", jobID, detail, now.UnixMilli())
	}); err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	latest := c.app.jobManager().get(jobID)
	if latest == nil {
		latest = cancelled
	}
	return &pb.CancelJobResponse{Job: latest.snapshot()}, nil
}
