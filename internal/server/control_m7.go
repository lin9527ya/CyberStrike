package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/id"
	"github.com/cyberstrike/cyberstrike/internal/store"
	"github.com/cyberstrike/cyberstrike/internal/task"
)

func taskStateShort(s pb.TaskState) string {
	return strings.TrimPrefix(s.String(), "TASK_STATE_")
}

func errorCodeShortName(c pb.SemanticErrorCode) string {
	return strings.TrimPrefix(c.String(), "SEMANTIC_ERROR_CODE_")
}

func isTerminalTaskState(s pb.TaskState) bool {
	return task.IsTerminal(s)
}

// GetDiagnostics returns a single-pane diagnostic view that correlates the
// control plane, sessions/transport, tasks/transitions, policy/leases,
// events/audit and footprint cleanup layers for a TraceID, task or session.
func (c *ControlServer) GetDiagnostics(ctx context.Context, req *pb.GetDiagnosticsRequest) (*pb.GetDiagnosticsResponse, error) {
	if _, err := c.auth(ctx); err != nil {
		return nil, err
	}
	traceID := strings.TrimSpace(req.GetTraceId())
	taskID := strings.TrimSpace(req.GetTaskId())
	sessionID := strings.TrimSpace(req.GetSessionId())
	if traceID == "" && taskID == "" && sessionID == "" {
		return nil, status.Error(codes.InvalidArgument, "trace_id, task_id or session_id is required")
	}
	now := c.now()
	resp := &pb.GetDiagnosticsResponse{GeneratedAt: timestamppb.New(now)}
	queryParts := []string{}
	if traceID != "" {
		queryParts = append(queryParts, "trace="+traceID)
	}
	if taskID != "" {
		queryParts = append(queryParts, "task="+taskID)
	}
	if sessionID != "" {
		queryParts = append(queryParts, "session="+sessionID)
	}
	resp.Query = strings.Join(queryParts, " ")

	var tasks []*pb.Task
	if taskID != "" {
		tk, err := c.app.tasks.GetTask(ctx, taskID)
		if err != nil {
			if strings.Contains(err.Error(), "not found") {
				return nil, status.Error(codes.NotFound, "task not found")
			}
			return nil, status.Error(codes.Internal, err.Error())
		}
		tasks = append(tasks, tk)
		if traceID == "" {
			traceID = tk.GetTraceId()
		}
		if sessionID == "" {
			sessionID = tk.GetSessionId()
		}
	} else if traceID != "" {
		ts, err := c.app.tasks.ListTasksByTrace(ctx, traceID)
		if err != nil {
			return nil, status.Error(codes.Internal, err.Error())
		}
		tasks = append(tasks, ts...)
	} else {
		ts, err := c.app.tasks.ListTasks(ctx, sessionID, 500)
		if err != nil {
			return nil, status.Error(codes.Internal, err.Error())
		}
		tasks = append(tasks, ts...)
	}
	sort.SliceStable(tasks, func(i, j int) bool {
		if !tasks[i].GetCreatedAt().AsTime().Equal(tasks[j].GetCreatedAt().AsTime()) {
			return tasks[i].GetCreatedAt().AsTime().Before(tasks[j].GetCreatedAt().AsTime())
		}
		return tasks[i].GetTaskId() < tasks[j].GetTaskId()
	})
	resp.Tasks = tasks

	traceSet := map[string]bool{}
	taskSet := map[string]bool{}
	sessionSet := map[string]bool{}
	if traceID != "" {
		traceSet[traceID] = true
	}
	if sessionID != "" {
		sessionSet[sessionID] = true
	}
	for _, tk := range tasks {
		if tk.GetTraceId() != "" {
			traceSet[tk.GetTraceId()] = true
		}
		taskSet[tk.GetTaskId()] = true
		if tk.GetSessionId() != "" {
			sessionSet[tk.GetSessionId()] = true
		}
	}
	// Transitions for all correlated trace ids.
	seenTransitions := map[string]bool{}
	for tid := range traceSet {
		trs, err := c.app.tasks.ListTransitionsByTrace(ctx, tid)
		if err != nil {
			return nil, status.Error(codes.Internal, err.Error())
		}
		for _, tr := range trs {
			if !seenTransitions[tr.GetTransitionId()] {
				seenTransitions[tr.GetTransitionId()] = true
				resp.Transitions = append(resp.Transitions, tr)
			}
		}
	}
	sort.SliceStable(resp.Transitions, func(i, j int) bool {
		a, b := resp.Transitions[i].GetOccurredAt().AsTime(), resp.Transitions[j].GetOccurredAt().AsTime()
		if !a.Equal(b) {
			return a.Before(b)
		}
		return resp.Transitions[i].GetTransitionId() < resp.Transitions[j].GetTransitionId()
	})

	// Sessions.
	allSessions, err := c.ListSessions(ctx, &pb.ListSessionsRequest{IncludeClosed: true})
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	type sessionLifecycle struct {
		parentSessionID string
		offlineSince    int64
		lostAt          int64
	}
	sessionLifecycleByID := map[string]sessionLifecycle{}
	lifeRows, err := c.app.store.DB().QueryContext(ctx, `
SELECT session_id, parent_session_id, offline_since, lost_at FROM sessions`)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	for lifeRows.Next() {
		var sessionID string
		var lc sessionLifecycle
		if err := lifeRows.Scan(&sessionID, &lc.parentSessionID, &lc.offlineSince, &lc.lostAt); err != nil {
			lifeRows.Close()
			return nil, status.Error(codes.Internal, err.Error())
		}
		sessionLifecycleByID[sessionID] = lc
	}
	if err := lifeRows.Err(); err != nil {
		lifeRows.Close()
		return nil, status.Error(codes.Internal, err.Error())
	}
	lifeRows.Close()
	sessionMap := map[string]*pb.SessionSummary{}
	for _, sm := range allSessions.GetSessions() {
		sessionMap[sm.GetSessionId()] = sm
		if sessionSet[sm.GetSessionId()] {
			resp.Sessions = append(resp.Sessions, sm)
		}
	}
	sort.SliceStable(resp.Sessions, func(i, j int) bool { return resp.Sessions[i].GetSessionId() < resp.Sessions[j].GetSessionId() })

	// Leases.
	allLeases, err := c.app.tasks.ListLeases(ctx)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	leaseMap := map[string]*pb.SessionLease{}
	for _, l := range allLeases {
		if len(sessionSet) == 0 || sessionSet[l.GetSessionId()] {
			resp.Leases = append(resp.Leases, l)
			leaseMap[l.GetSessionId()] = l
		}
	}

	// Footprints.
	if len(sessionSet) > 0 || len(taskSet) > 0 {
		fps, err := c.diagnosticFootprints(ctx, sessionSet, taskSet)
		if err != nil {
			return nil, status.Error(codes.Internal, err.Error())
		}
		resp.Footprints = fps
	}

	// Events (outbox) and audit ledger correlated by trace/task/session.
	events, err := c.diagnosticEvents(ctx, traceSet, taskSet, sessionSet)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	resp.Events = events
	audit, err := c.diagnosticAudit(ctx, traceSet, taskSet, sessionSet)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	resp.Audit = audit

	// Findings and probable layer.
	var findings []*pb.DiagnosticFinding
	add := func(layer, st, detail string, evidence map[string]string) {
		findings = append(findings, &pb.DiagnosticFinding{Layer: layer, Status: st, Detail: detail, Evidence: evidence})
	}
	// Sessions.
	for sid := range sessionSet {
		sm := sessionMap[sid]
		if sm == nil {
			add("transport.session_missing", "BLOCKED", "session "+sid+" not found for correlated tasks", map[string]string{"session_id": sid})
			continue
		}
		lastSeen := ""
		if sm.GetLastSeenAt() != nil {
			lastSeen = sm.GetLastSeenAt().AsTime().UTC().Format(time.RFC3339)
		}
		lc := sessionLifecycleByID[sid]
		formatLifecycleTime := func(ms int64) string {
			if ms <= 0 {
				return ""
			}
			return time.UnixMilli(ms).UTC().Format(time.RFC3339)
		}
		ev := map[string]string{
			"session_id": sm.GetSessionId(), "state": sm.GetState(), "sleep_sec": fmt.Sprint(sm.GetSleepSec()),
			"last_seen_at": lastSeen, "vrf_id": sm.GetVrfId(),
			"parent_session_id": lc.parentSessionID, "offline_since": formatLifecycleTime(lc.offlineSince),
			"lost_at": formatLifecycleTime(lc.lostAt),
		}
		if sm.GetState() == "ONLINE" {
			add("transport.session", "OK", "session ONLINE", ev)
		} else if sm.GetState() == "SUSPENDED_OFFLINE" && lc.lostAt > 0 {
			add("transport.session_lost", "BLOCKED", "session declared lost; unresolved tasks are terminal and leases were reclaimed", ev)
		} else {
			add("transport.implant_offline", "BLOCKED", "session state "+sm.GetState(), ev)
		}
	}
	// Leases.
	for _, l := range resp.Leases {
		active := l.GetLockMode() != pb.LeaseMode_LEASE_MODE_FREE &&
			(l.GetExpiresAt() != nil && l.GetExpiresAt().AsTime().After(now))
		ev := map[string]string{
			"session_id": l.GetSessionId(), "holder_id": l.GetHolderId(), "holder_kind": l.GetHolderKind(),
			"lock_mode":     strings.TrimPrefix(l.GetLockMode().String(), "LEASE_MODE_"),
			"fencing_token": fmt.Sprint(l.GetFencingToken()), "lease_phase": strings.TrimPrefix(l.GetLeasePhase().String(), "LEASE_PHASE_"),
		}
		if active {
			add("governance.lease", "INFO", "session lease active", ev)
			if l.GetLeasePhase() == pb.LeasePhase_LEASE_PHASE_HUMAN_CLAIM {
				add("governance.lease", "WARN", "human claim is in effect", ev)
			}
		}
	}
	// Tasks.
	artifacts := map[string]string{}
	for _, tk := range tasks {
		state := taskStateShort(tk.GetState())
		sid := tk.GetSessionId()
		sm := sessionMap[sid]
		sessionOnline := sm != nil && sm.GetState() == "ONLINE"
		baseEv := map[string]string{
			"task_id": tk.GetTaskId(), "state": state, "capability_id": tk.GetCapabilityId(),
			"session_id": sid, "trace_id": tk.GetTraceId(), "actor_id": tk.GetActor().GetActorId(),
			"error_code": errorCodeShortName(tk.GetErrorCode()),
		}
		if updated := tk.GetUpdatedAt(); updated != nil {
			baseEv["updated_at"] = updated.AsTime().UTC().Format(time.RFC3339)
		}
		if len(tk.GetPolicyVerdict().GetMatchedRuleId()) > 0 {
			baseEv["matched_rule"] = tk.GetPolicyVerdict().GetMatchedRuleId()
			baseEv["policy_verdict"] = strings.TrimPrefix(tk.GetPolicyVerdict().GetVerdict().String(), "POLICY_VERDICT_KIND_")
		}
		switch state {
		case "COMMITTED", "COMPLETED_AFTER_CANCEL":
			add("task.lifecycle", "OK", "task terminal "+state, baseEv)
		case "PENDING_APPROVAL":
			add("governance.hitl", "BLOCKED", "awaiting human approval"+
				approvalSuffix(tk.GetApprovalId()), baseEv)
		case "REJECTED_POLICY":
			add("governance.policy", "FAILED", "rejected by policy: "+tk.GetErrorDetail(), baseEv)
		case "REJECTED_HUMAN":
			add("governance.hitl", "FAILED", "rejected by human: "+tk.GetErrorDetail(), baseEv)
		case "INVALIDATED_STALE":
			add("governance.precondition", "WARN", "approval invalidated stale: "+tk.GetErrorDetail(), baseEv)
		case "QUEUED":
			if !sessionOnline {
				add("transport.implant_offline", "BLOCKED", "task queued while session is not online", baseEv)
			} else if l := leaseMap[sid]; l != nil && l.GetLockMode() == pb.LeaseMode_LEASE_MODE_EXCLUSIVE_MUTATE &&
				l.GetHolderId() != "" && l.GetHolderId() != tk.GetActor().GetActorId() {
				add("governance.lease", "BLOCKED", "task queued behind lease held by "+l.GetHolderId(), baseEv)
			} else {
				add("task.dispatch_queue", "INFO", "queued for dispatcher", baseEv)
			}
		case "DISPATCHED", "RUNNING":
			if !sessionOnline {
				add("transport.implant_offline", "BLOCKED", "task "+state+" while session is not online", baseEv)
			} else {
				st := "INFO"
				detail := "awaiting beacon poll/result"
				sleep := uint32(60)
				if sm != nil && sm.GetSleepSec() > 0 {
					sleep = sm.GetSleepSec()
				}
				if updated := tk.GetUpdatedAt(); updated != nil {
					age := now.Sub(updated.AsTime())
					if age > time.Duration(2*int(sleep)+10)*time.Second {
						st = "WARN"
						detail = fmt.Sprintf("no result after %s (beacon sleep %ds)", age.Round(time.Second), sleep)
					}
				}
				add("implant.poll_window", st, detail, baseEv)
			}
		case "PROBING_TARGET":
			add("implant.ack_loss", "WARN", "result receipt missing; probing task state", baseEv)
		case "UNCERTAIN_MANUAL_CHECK":
			add("task.manual_check", "BLOCKED", "AT_MOST_ONCE task state uncertain; manual check required", baseEv)
		case "UNCERTAIN_SESSION_LOST":
			add("task.session_lost", "BLOCKED", "session declared lost before target state could be reconciled: "+tk.GetErrorDetail(), baseEv)
		case "RESULT_RECEIVED", "NORMALIZED":
			add("task.pipeline", "INFO", "result in commit pipeline", baseEv)
		case "CANCEL_REQUESTED":
			add("task.control_frame", "INFO", "cancel control frame pending on target", baseEv)
		default:
			if isTerminalTaskState(tk.GetState()) {
				add("task.lifecycle", "WARN", "terminal "+state+": "+tk.GetErrorDetail(), baseEv)
			} else {
				add("task.policy_eval", "INFO", "task in "+state, baseEv)
			}
		}
		if aid := tk.GetResultArtifactId(); aid != "" {
			var parseStatus string
			err := c.app.store.DB().QueryRowContext(ctx, `SELECT parse_status FROM blobs WHERE artifact_id = ?`, aid).Scan(&parseStatus)
			if err == nil {
				artifacts[aid] = parseStatus
				if parseStatus == "PARSED" {
					add("analyzer.offline_parse", "OK", "artifact parsed", map[string]string{"artifact_id": aid, "task_id": tk.GetTaskId()})
				} else {
					add("analyzer.offline_parse", "WARN", "artifact parse status "+parseStatus, map[string]string{"artifact_id": aid, "task_id": tk.GetTaskId()})
				}
			}
		}
	}
	// Cleanup footprints.
	pendingFP := 0
	for _, f := range resp.Footprints {
		if f.GetStatus() == "PENDING_CLEANUP" {
			pendingFP++
		}
	}
	if len(resp.Footprints) > 0 {
		if pendingFP > 0 {
			add("cleanup.footprints", "WARN", fmt.Sprintf("%d pending footprint(s) require cleanup", pendingFP),
				map[string]string{"pending": fmt.Sprint(pendingFP), "total": fmt.Sprint(len(resp.Footprints))})
		} else {
			add("cleanup.footprints", "OK", "no pending footprints", map[string]string{"total": fmt.Sprint(len(resp.Footprints))})
		}
	}
	sort.SliceStable(findings, func(i, j int) bool {
		if findings[i].GetLayer() != findings[j].GetLayer() {
			return findings[i].GetLayer() < findings[j].GetLayer()
		}
		if findings[i].GetStatus() != findings[j].GetStatus() {
			return findings[i].GetStatus() < findings[j].GetStatus()
		}
		return findings[i].GetDetail() < findings[j].GetDetail()
	})
	resp.Findings = findings
	resp.ProbableLayer = probableDiagnosticLayer(findings)
	terminalCount := 0
	for _, tk := range tasks {
		if isTerminalTaskState(tk.GetState()) {
			terminalCount++
		}
	}
	resp.Summary = fmt.Sprintf("tasks=%d terminal=%d sessions=%d events=%d audit=%d findings=%d probable_layer=%s",
		len(tasks), terminalCount, len(resp.Sessions), len(resp.Events), len(resp.Audit), len(findings), resp.ProbableLayer)
	return resp, nil
}

func approvalSuffix(approvalID string) string {
	if approvalID == "" {
		return ""
	}
	return " (approval " + approvalID + ")"
}

func probableDiagnosticLayer(findings []*pb.DiagnosticFinding) string {
	priority := []string{
		"governance.hitl", "governance.lease", "governance.policy", "transport.session_lost",
		"transport.implant_offline", "transport.session_missing", "task.session_lost", "task.manual_check",
		"governance.precondition",
		"implant.ack_loss", "implant.poll_window", "analyzer.offline_parse", "cleanup.footprints",
		"task.dispatch_queue", "task.pipeline", "task.control_frame", "task.policy_eval", "task.lifecycle",
	}
	byLayer := map[string][]string{}
	for _, f := range findings {
		byLayer[f.GetLayer()] = append(byLayer[f.GetLayer()], f.GetStatus())
	}
	for _, wantStatus := range []string{"BLOCKED", "WARN", "FAILED", "INFO"} {
		for _, layer := range priority {
			for _, st := range byLayer[layer] {
				if st == wantStatus {
					return layer
				}
			}
		}
	}
	return "none"
}

func (c *ControlServer) diagnosticFootprints(ctx context.Context, sessionSet, taskSet map[string]bool) ([]*pb.FootprintRecord, error) {
	query := `SELECT footprint_id, session_id, host_entity_id, task_id, kind, target,
                     cleanup_capability_id, cleanup_params_json, status, created_at, cleaned_at
FROM footprints WHERE 1=0`
	var args []any
	for sid := range sessionSet {
		query += ` OR session_id = ?`
		args = append(args, sid)
	}
	for tid := range taskSet {
		query += ` OR task_id = ?`
		args = append(args, tid)
	}
	query += ` ORDER BY created_at DESC LIMIT 200`
	rows, err := c.app.store.DB().QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*pb.FootprintRecord
	for rows.Next() {
		var rec pb.FootprintRecord
		var created, cleaned int64
		if err := rows.Scan(&rec.FootprintId, &rec.SessionId, &rec.HostEntityId, &rec.TaskId,
			&rec.Kind, &rec.Target, &rec.CleanupCapabilityId, &rec.CleanupParamsJson,
			&rec.Status, &created, &cleaned); err != nil {
			return nil, err
		}
		rec.CreatedAt = timestamppb.New(time.UnixMilli(created).UTC())
		if cleaned > 0 {
			rec.CleanedAt = timestamppb.New(time.UnixMilli(cleaned).UTC())
		}
		out = append(out, &rec)
	}
	return out, rows.Err()
}

func (c *ControlServer) diagnosticEvents(ctx context.Context, traceSet, taskSet, sessionSet map[string]bool) ([]*pb.DiagnosticEvent, error) {
	query := `SELECT seq, topic, aggregate_type, aggregate_id, trace_id, created_at, payload
FROM outbox WHERE 1=0`
	var args []any
	for tid := range traceSet {
		query += ` OR trace_id = ?`
		args = append(args, tid)
	}
	for sid := range sessionSet {
		query += ` OR (aggregate_type = 'session' AND aggregate_id = ?)`
		args = append(args, sid)
	}
	for tid := range taskSet {
		query += ` OR (aggregate_type = 'task' AND aggregate_id = ?)`
		args = append(args, tid)
	}
	query += ` ORDER BY created_at ASC, seq ASC LIMIT 500`
	rows, err := c.app.store.DB().QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	seen := map[int64]bool{}
	var out []*pb.DiagnosticEvent
	for rows.Next() {
		var ev pb.DiagnosticEvent
		var payload []byte
		if err := rows.Scan(&ev.Seq, &ev.Topic, &ev.AggregateType, &ev.AggregateId, &ev.TraceId, &ev.OccurredAtMs, &payload); err != nil {
			return nil, err
		}
		if seen[int64(ev.Seq)] {
			continue
		}
		seen[int64(ev.Seq)] = true
		ev.PayloadJson = string(payload)
		out = append(out, &ev)
	}
	return out, rows.Err()
}

func (c *ControlServer) diagnosticAudit(ctx context.Context, traceSet, taskSet, sessionSet map[string]bool) ([]*pb.DiagnosticAudit, error) {
	query := `SELECT audit_id, trace_id, actor_kind, actor_id, action, target_type, target_id, detail_json, created_at
FROM audit_ledger WHERE 1=0`
	var args []any
	for tid := range traceSet {
		query += ` OR trace_id = ?`
		args = append(args, tid)
	}
	for sid := range sessionSet {
		query += ` OR (target_type = 'session' AND target_id = ?)`
		args = append(args, sid)
	}
	for tid := range taskSet {
		query += ` OR (target_type = 'task' AND target_id = ?)`
		args = append(args, tid)
	}
	query += ` ORDER BY created_at ASC, audit_id ASC LIMIT 500`
	rows, err := c.app.store.DB().QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*pb.DiagnosticAudit
	for rows.Next() {
		var a pb.DiagnosticAudit
		if err := rows.Scan(&a.AuditId, &a.TraceId, &a.ActorKind, &a.ActorId, &a.Action,
			&a.TargetType, &a.TargetId, &a.DetailJson, &a.CreatedAtMs); err != nil {
			return nil, err
		}
		out = append(out, &a)
	}
	return out, rows.Err()
}

// FreezeServer performs a reversible cold-lock: audit the request, evict
// in-memory KEK/DEK material by closing stores, and exit while keeping
// key_envelope.sealed intact for passphrase recovery.
func (c *ControlServer) FreezeServer(ctx context.Context, req *pb.FreezeServerRequest) (*pb.FreezeServerResponse, error) {
	operator, err := c.auth(ctx)
	if err != nil {
		return nil, err
	}
	if !req.GetConfirm() {
		return nil, status.Error(codes.InvalidArgument, "confirm=true is required for server freeze")
	}
	now := c.now()
	traceID := id.New()
	if err := c.app.store.Write(ctx, func(tx *sql.Tx) error {
		detail, _ := json.Marshal(map[string]any{"reason": req.GetReason(), "mode": "reversible_cold_lock"})
		return store.AppendAudit(ctx, tx, traceID, "HUMAN", operator, "server.freeze", "server", c.app.serverID, detail, now.UnixMilli())
	}); err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	c.app.TouchActivity()
	go func() {
		time.Sleep(150 * time.Millisecond)
		if err := c.app.Close(); err != nil {
			c.logger.Warn("freeze shutdown completed with error", "err", err)
		}
	}()
	return &pb.FreezeServerResponse{Accepted: true}, nil
}
