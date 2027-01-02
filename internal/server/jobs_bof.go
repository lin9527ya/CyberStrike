package server

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/id"
	"github.com/cyberstrike/cyberstrike/internal/store"
	"github.com/cyberstrike/cyberstrike/internal/task"
)

// Server-side job registry integration for Workhorse async BOF jobs
// (linux.bof_async). The implant remains the source of truth for job state;
// task results from action=start/poll/stop update the server registry so the
// existing ListJobs/CancelJob APIs can display and cancel sensor jobs.

func validBofAsyncJobID(id string) bool {
	if !strings.HasPrefix(id, "bofjob-") || len(id) < 8 || len(id) > 128 {
		return false
	}
	for _, r := range id {
		if r == '-' || r == '_' || r == '.' ||
			(r >= '0' && r <= '9') || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') {
			continue
		}
		return false
	}
	return true
}

func bofAsyncAction(params []byte) string {
	var p struct {
		Action string `json:"action"`
	}
	if err := json.Unmarshal(params, &p); err != nil {
		return ""
	}
	action := strings.ToLower(strings.TrimSpace(p.Action))
	if action == "" {
		return "start"
	}
	return action
}

func bofAsyncFieldNumber(fields map[string]*structpb.Value, key string) int64 {
	if fields == nil {
		return 0
	}
	v := fields[key]
	if v == nil {
		return 0
	}
	if n, ok := v.AsInterface().(float64); ok {
		return int64(n)
	}
	return 0
}

func bofAsyncFieldBool(fields map[string]*structpb.Value, key string) bool {
	if fields == nil {
		return false
	}
	v := fields[key]
	if v == nil {
		return false
	}
	b, _ := v.AsInterface().(bool)
	return b
}

func bofAsyncFieldString(fields map[string]*structpb.Value, key string) string {
	if fields == nil {
		return ""
	}
	v := fields[key]
	if v == nil {
		return ""
	}
	return v.GetStringValue()
}

func isTerminalBofAsyncState(state string) bool {
	switch strings.ToUpper(strings.TrimSpace(state)) {
	case "COMPLETED", "FAILED", "STOPPED":
		return true
	default:
		return false
	}
}

func mapBofAsyncJobState(state string) string {
	switch strings.ToUpper(strings.TrimSpace(state)) {
	case "COMPLETED":
		return jobStateCompleted
	case "STOPPED":
		return jobStateCancelled
	default:
		return jobStateFailed
	}
}

// observeTaskResult registers and updates async BOF jobs in the server job
// registry from committed task results.
func (a *App) observeTaskResult(_ context.Context, ev task.ResultEvent) {
	if a == nil || a.jobManager() == nil || ev.CapabilityID != "linux.bof_async" {
		return
	}
	action := bofAsyncAction(ev.ParamsJSON)
	if action == "" {
		return
	}
	var fields map[string]*structpb.Value
	if ev.ErrorCode == "OK" && len(ev.Payload) > 0 && ev.PayloadType == "google.protobuf.Struct" {
		var st structpb.Struct
		if err := proto.Unmarshal(ev.Payload, &st); err == nil {
			fields = st.GetFields()
		}
	}
	jobID := bofAsyncFieldString(fields, "job_id")
	if action == "start" {
		if ev.ErrorCode != "OK" || ev.FinalState != task.StateCommitted || !validBofAsyncJobID(jobID) {
			return
		}
		if a.jobManager().isActive(jobID) || a.jobManager().get(jobID) != nil {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		var vrfID string
		if err := a.store.DB().QueryRowContext(ctx, `SELECT vrf_id FROM sessions WHERE session_id = ?`, ev.SessionID).Scan(&vrfID); err != nil {
			if a.logger != nil {
				a.logger.Warn("bof_async job register: load session failed", "session_id", ev.SessionID, "job_id", jobID, "err", err)
			}
			return
		}
		entry := bofAsyncFieldString(fields, "entry")
		operator := strings.TrimSpace(ev.ActorID)
		if operator == "" {
			operator = "operator"
		}
		meta, _ := json.Marshal(map[string]any{
			"task_id": ev.TaskID, "job_id": jobID, "entry": entry,
		})
		var deadlineAt time.Time
		if ms := bofAsyncFieldNumber(fields, "deadline_at_ms"); ms > 0 {
			deadlineAt = time.UnixMilli(ms).UTC()
		}
		_, err := a.registerJob(ctx, jobSpec{
			JobID: jobID, Kind: jobKindBofAsync, SessionID: ev.SessionID, VRFID: vrfID,
			Summary: "async BOF " + entry, Operator: operator, Target: entry,
			TraceID: ev.TraceID, ParamsJSON: string(meta), DeadlineAt: deadlineAt,
			Cancel: func(reason string) error {
				return a.stopBofAsyncJob(jobID, ev.SessionID, vrfID, operator, ev.TraceID, reason)
			},
		})
		if err != nil {
			if a.logger != nil {
				a.logger.Warn("bof_async job register failed", "session_id", ev.SessionID, "job_id", jobID, "err", err)
			}
			return
		}
		state := bofAsyncFieldString(fields, "state")
		if isTerminalBofAsyncState(state) {
			a.finishJob(jobID, mapBofAsyncJobState(state), bofAsyncFieldString(fields, "error"))
		}
		return
	}
	if action != "poll" && action != "stop" {
		return
	}
	if !validBofAsyncJobID(jobID) || !a.jobManager().isActive(jobID) {
		return
	}
	if ev.ErrorCode != "OK" || ev.FinalState != task.StateCommitted {
		detail := strings.TrimSpace(ev.ErrorDetail)
		if detail == "" {
			detail = ev.ErrorCode
		}
		a.finishJob(jobID, jobStateFailed, "bof_async "+action+": "+detail)
		return
	}
	if action == "poll" {
		if rec := a.jobManager().get(jobID); rec != nil && rec.sessionID == ev.SessionID {
			a.emitBofAsyncOutput(rec, fields)
		}
	}
	if n := bofAsyncFieldNumber(fields, "output_bytes"); n > 0 {
		a.setBofAsyncBytes(jobID, uint64(n))
	}
	state := bofAsyncFieldString(fields, "state")
	if isTerminalBofAsyncState(state) {
		a.finishJob(jobID, mapBofAsyncJobState(state), bofAsyncFieldString(fields, "error"))
	}
}

type bofAsyncTelemetryJob struct {
	JobID        string `json:"job_id"`
	Entry        string `json:"entry"`
	State        string `json:"state"`
	OutputBytes  int64  `json:"output_bytes"`
	DeadlineAtMS int64  `json:"deadline_at_ms"`
	Error        string `json:"error"`
}

// observeBofAsyncTelemetry reconciles active server-side async BOF jobs from
// a Workhorse telemetry snapshot. Unknown/invalid jobs and jobs from another
// session are ignored; terminal states close the server job idempotently.

// loadPersistedBofAsyncJobs loads persisted async BOF job history into the
// in-memory registry on startup. Non-terminal rows left by a previous server
// process are marked failed first; active Workhorse jobs can still be
// recovered and re-registered by telemetry with the same job_id.
func (a *App) loadPersistedBofAsyncJobs(ctx context.Context) error {
	if a == nil || a.store == nil {
		return nil
	}
	now := time.Now().UTC()
	if err := a.store.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `
UPDATE async_bof_jobs SET state = ?, error = ?, updated_at = ?, finished_at = ?
WHERE state IN (?, ?)`,
			jobStateFailed, "server restarted before terminal update",
			now.UnixMilli(), now.UnixMilli(), jobStateRunning, jobStateCancelling)
		return err
	}); err != nil {
		return err
	}
	rows, err := a.store.DB().QueryContext(ctx, `
SELECT job_id, session_id, vrf_id, entry, state, operator, trace_id, output_bytes, error,
       started_at, updated_at, finished_at, deadline_at, params_json
FROM async_bof_jobs ORDER BY finished_at DESC, started_at DESC LIMIT ?`, jobMaxFinished)
	if err != nil {
		return err
	}
	defer rows.Close()
	var loaded []*jobRecord
	for rows.Next() {
		var (
			jobID, sessionID, vrfID, entry, state, operator, traceID, errMsg, paramsJSON string
			outputBytes, startedAt, updatedAt, finishedAt, deadlineAt                    int64
		)
		if err := rows.Scan(&jobID, &sessionID, &vrfID, &entry, &state, &operator, &traceID,
			&outputBytes, &errMsg, &startedAt, &updatedAt, &finishedAt, &deadlineAt, &paramsJSON); err != nil {
			return err
		}
		rec := &jobRecord{
			jobID: jobID, kind: jobKindBofAsync, sessionID: sessionID, vrfID: vrfID,
			summary: "async BOF " + entry, operator: operator, target: entry,
			traceID: traceID, paramsJSON: paramsJSON,
			startedAt:  time.UnixMilli(startedAt).UTC(),
			updatedAt:  time.UnixMilli(updatedAt).UTC(),
			finishedAt: time.UnixMilli(finishedAt).UTC(),
			state:      state, errorMsg: errMsg, bytesOut: uint64(outputBytes),
		}
		if deadlineAt > 0 {
			rec.deadlineAt = time.UnixMilli(deadlineAt).UTC()
		}
		loaded = append(loaded, rec)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	m := a.jobManager()
	m.mu.Lock()
	m.finished = loaded
	m.mu.Unlock()
	return nil
}

func (a *App) observeBofAsyncTelemetry(sessionID string, payload []byte) {
	if a == nil || a.jobManager() == nil || len(payload) == 0 {
		return
	}
	var snap struct {
		BofJobs []bofAsyncTelemetryJob `json:"bof_jobs"`
	}
	if err := json.Unmarshal(payload, &snap); err != nil || len(snap.BofJobs) == 0 {
		return
	}
	for _, j := range snap.BofJobs {
		if !validBofAsyncJobID(j.JobID) {
			continue
		}
		rec := a.jobManager().get(j.JobID)
		if rec == nil || !a.jobManager().isActive(j.JobID) {
			// Recover an active job that is unknown to this server process
			// (e.g. Teamserver restarted while the Workhorse job kept running).
			if isTerminalBofAsyncState(j.State) {
				continue
			}
			if rec != nil {
				a.jobManager().removeFinished(j.JobID)
			}
			rec = a.registerRecoveredBofAsyncJob(sessionID, j)
			if rec == nil {
				continue
			}
		}
		if rec.sessionID != sessionID || !a.jobManager().isActive(j.JobID) {
			continue
		}
		if j.OutputBytes > 0 {
			a.setBofAsyncBytes(j.JobID, uint64(j.OutputBytes))
		}
		if isTerminalBofAsyncState(j.State) {
			a.finishJob(j.JobID, mapBofAsyncJobState(j.State), j.Error)
		}
	}
}

// registerRecoveredBofAsyncJob re-registers a running async BOF job reported
// by Workhorse telemetry when the server registry no longer has it.
func (a *App) registerRecoveredBofAsyncJob(sessionID string, j bofAsyncTelemetryJob) *jobRecord {
	if a == nil || a.store == nil || a.jobManager() == nil || !validBofAsyncJobID(j.JobID) {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var vrfID string
	if err := a.store.DB().QueryRowContext(ctx, `SELECT vrf_id FROM sessions WHERE session_id = ?`, sessionID).Scan(&vrfID); err != nil {
		return nil
	}
	entry := strings.TrimSpace(j.Entry)
	if entry == "" {
		entry = "go"
	}
	if len(entry) > 128 {
		entry = entry[:128]
	}
	var deadlineAt time.Time
	if j.DeadlineAtMS > 0 {
		deadlineAt = time.UnixMilli(j.DeadlineAtMS).UTC()
	}
	jobID, sid, vrf, traceID := j.JobID, sessionID, vrfID, id.New()
	operator := "operator"
	meta, _ := json.Marshal(map[string]any{
		"job_id": jobID, "entry": entry, "recovered": true,
	})
	_, err := a.registerJob(ctx, jobSpec{
		JobID: jobID, Kind: jobKindBofAsync, SessionID: sid, VRFID: vrf,
		Summary: "async BOF " + entry, Operator: operator, Target: entry,
		TraceID: traceID, ParamsJSON: string(meta), DeadlineAt: deadlineAt,
		Cancel: func(reason string) error {
			return a.stopBofAsyncJob(jobID, sid, vrf, operator, traceID, reason)
		},
	})
	if err != nil {
		// A concurrent telemetry frame may have registered it first.
		return a.jobManager().get(jobID)
	}
	return a.jobManager().get(jobID)
}

const (
	bofOutputChunkBytes = 4 << 10
	bofOutputPerObserve = 64 << 10
)

// emitBofAsyncOutput forwards bounded output chunks from a poll result into
// the outbox as `job.output` events, deduplicated by a per-job byte cursor.
func (a *App) emitBofAsyncOutput(rec *jobRecord, fields map[string]*structpb.Value) {
	if a == nil || a.store == nil || rec == nil || fields == nil {
		return
	}
	output := bofAsyncFieldString(fields, "output")
	if output == "" {
		return
	}
	offset := bofAsyncFieldNumber(fields, "offset")
	nextOffset := bofAsyncFieldNumber(fields, "next_offset")
	if offset < 0 || nextOffset <= offset {
		return
	}
	end := offset + int64(len(output))
	if end > nextOffset {
		end = nextOffset
	}
	rec.mu.Lock()
	start := int64(rec.outputCursor)
	rec.mu.Unlock()
	if start < offset {
		start = offset
	}
	if start >= end {
		return
	}
	available := end - start
	if available > bofOutputPerObserve {
		available = bofOutputPerObserve
	}
	now := time.Now().UTC().UnixMilli()
	var events [][]byte
	cursor := start
	limit := start + available
	agentTruncated := bofAsyncFieldBool(fields, "truncated")
	for cursor < limit {
		n := limit - cursor
		if n > bofOutputChunkBytes {
			n = bofOutputChunkBytes
		}
		from := int(cursor - offset)
		to := from + int(n)
		if from < 0 || to > len(output) {
			break
		}
		chunk := []byte(output[from:to])
		remaining := end - (cursor + n)
		payload, _ := json.Marshal(map[string]any{
			"job_id": rec.jobID, "session_id": rec.sessionID,
			"offset": cursor, "next_offset": cursor + n,
			"output_base64":   base64.StdEncoding.EncodeToString(chunk),
			"remaining_bytes": remaining,
			"truncated":       remaining > 0 || agentTruncated,
		})
		events = append(events, payload)
		cursor += n
	}
	if len(events) == 0 {
		return
	}
	rec.mu.Lock()
	if uint64(cursor) > rec.outputCursor {
		rec.outputCursor = uint64(cursor)
	}
	rec.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := a.store.Write(ctx, func(tx *sql.Tx) error {
		for _, payload := range events {
			if _, err := store.AppendOutbox(ctx, tx, "job.output", "job", rec.jobID, rec.traceID, payload, now); err != nil {
				return err
			}
		}
		return nil
	}); err != nil && a.logger != nil {
		a.logger.Warn("bof_async output outbox persist failed", "job_id", rec.jobID, "err", err)
	}
}

// setBofAsyncBytes updates the in-memory job bytes_out and persists the
// cumulative counter for async BOF history.
func (a *App) setBofAsyncBytes(jobID string, total uint64) {
	if a == nil || jobID == "" || total == 0 {
		return
	}
	a.jobManager().setBytesOut(jobID, total)
	if a.store == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	now := time.Now().UTC().UnixMilli()
	if err := a.store.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `
UPDATE async_bof_jobs SET output_bytes = CASE WHEN output_bytes < ? THEN ? ELSE output_bytes END,
 updated_at = ? WHERE job_id = ?`, total, total, now, jobID)
		return err
	}); err != nil && a.logger != nil {
		a.logger.Warn("bof_async output bytes persist failed", "job_id", jobID, "err", err)
	}
}

const (
	bofAsyncReapInterval = time.Second
	bofAsyncReapGrace    = 5 * time.Second
)

// reapExpiredBofAsyncJobs closes active async BOF jobs whose Workhorse
// deadline (plus grace) has passed without a terminal poll result.
func (a *App) reapExpiredBofAsyncJobs(now time.Time) int {
	if a == nil || a.jobManager() == nil {
		return 0
	}
	count := 0
	for _, rec := range a.expiredBofAsyncRecords(now) {
		if a.finishJob(rec.jobID, jobStateFailed, "async BOF deadline exceeded (no terminal poll observed)") {
			count++
		}
	}
	return count
}

func (a *App) expiredBofAsyncRecords(now time.Time) []*jobRecord {
	return a.jobManager().expiredBofAsync(now, bofAsyncReapGrace)
}

func runBofAsyncReaper(ctx context.Context, app *App, done chan struct{}) {
	if done != nil {
		defer close(done)
	}
	if app == nil {
		return
	}
	ticker := time.NewTicker(bofAsyncReapInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			app.reapExpiredBofAsyncJobs(now.UTC())
		}
	}
}

// stopBofAsyncJob dispatches a governed linux.bof_async action=stop task for an
// active server-tracked async BOF job. Human --force semantics downgrade the
// OPSEC HITL requirement; RoE hard denials still reject the stop task.
func (a *App) stopBofAsyncJob(jobID, sessionID, vrfID, operator, traceID, reason string) error {
	if a == nil || a.tasks == nil {
		return fmt.Errorf("bof_async cancel: task engine unavailable")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := a.requireActiveProject(ctx, vrfID); err != nil {
		return err
	}
	operator = strings.TrimSpace(operator)
	if operator == "" {
		operator = "operator"
	}
	params, _ := json.Marshal(map[string]any{"action": "stop", "job_id": jobID})
	tk, err := a.tasks.Create(ctx, task.CreateInput{
		SessionID: sessionID, CapabilityID: "linux.bof_async", ParamsJSON: params,
		IdempotencyKey: "bof-async-stop-" + jobID, TraceID: traceID,
		ActorID: operator, ActorKind: pb.ActorKind_ACTOR_KIND_HUMAN, ActorPriority: 1, Force: true,
	})
	if err != nil {
		return err
	}
	if tk.GetState() == pb.TaskState_TASK_STATE_REJECTED_POLICY || tk.GetState() == pb.TaskState_TASK_STATE_REJECTED_HUMAN {
		return fmt.Errorf("bof_async stop rejected by policy")
	}
	_ = reason
	return nil
}
