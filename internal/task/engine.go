// Package task implements the M1 persisted task state machine: idempotent
// submission, minimal RoE scope enforcement, dispatch and result commit.
package task

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/blob"
	"github.com/cyberstrike/cyberstrike/internal/capability"
	"github.com/cyberstrike/cyberstrike/internal/id"
	"github.com/cyberstrike/cyberstrike/internal/store"
	"github.com/cyberstrike/cyberstrike/internal/worldmodel"
)

const (
	defaultTaskTimeout  = 2 * time.Minute
	redispatchGrace     = 3 * time.Second
	inlineResultLimit   = 16 * 1024
	maxTasksPerDispatch = 8
)

// ErrLeaseHeld is returned when an exclusive mutate lease blocks a new task.
var ErrLeaseHeld = errors.New("task: session is under an exclusive lease")

// CreateInput is one idempotent task submission.
type CreateInput struct {
	SessionID      string
	CapabilityID   string
	ParamsJSON     []byte
	IdempotencyKey string
	TraceID        string
	ActorID        string
}

// Engine owns task lifecycle writes.
type Engine struct {
	store *store.Store
	world *worldmodel.Service
	blobs *blob.Store
	now   func() time.Time
}

func New(s *store.Store, w *worldmodel.Service, b *blob.Store) *Engine {
	return &Engine{store: s, world: w, blobs: b, now: func() time.Time { return time.Now().UTC() }}
}

// Create validates capability + RoE and persists an idempotent task.
func (e *Engine) Create(ctx context.Context, in CreateInput) (*pb.Task, error) {
	if strings.TrimSpace(in.SessionID) == "" {
		return nil, errors.New("task: session_id required")
	}
	if strings.TrimSpace(in.IdempotencyKey) == "" {
		return nil, errors.New("task: idempotency_key required")
	}
	now := e.now()

	var sessionState, metadataJSON, hostEntityID, allowedCIDRsJSON string
	err := e.store.DB().QueryRowContext(ctx, `
SELECT s.state, s.metadata_json, s.host_entity_id, COALESCE(l.allowed_cidrs_json, '[]')
FROM sessions s LEFT JOIN listeners l ON l.listener_id = s.listener_id
WHERE s.session_id = ?`, in.SessionID).Scan(&sessionState, &metadataJSON, &hostEntityID, &allowedCIDRsJSON)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("task: session %q not found", in.SessionID)
	}
	if err != nil {
		return nil, fmt.Errorf("task: load session: %w", err)
	}
	if sessionState == "CLOSED" || sessionState == "REVOKED" {
		return nil, fmt.Errorf("task: session %q is %s", in.SessionID, sessionState)
	}

	var meta struct {
		IPs []string `json:"ips"`
	}
	if err := json.Unmarshal([]byte(metadataJSON), &meta); err != nil {
		return nil, fmt.Errorf("task: session metadata: %w", err)
	}
	var allowed []string
	if err := json.Unmarshal([]byte(allowedCIDRsJSON), &allowed); err != nil {
		return nil, fmt.Errorf("task: listener scope: %w", err)
	}
	if err := checkRoE(meta.IPs, allowed); err != nil {
		return nil, err
	}

	capDesc, ok := capability.Lookup(in.CapabilityID)
	if !ok {
		return nil, fmt.Errorf("task: unknown capability %q", in.CapabilityID)
	}
	if err := capability.ValidateParams(capDesc, in.ParamsJSON); err != nil {
		return nil, fmt.Errorf("task: params for %s: %w", capDesc.ID, err)
	}
	if len(strings.TrimSpace(string(in.ParamsJSON))) == 0 {
		in.ParamsJSON = []byte("{}")
	}

	actorID := strings.TrimSpace(in.ActorID)
	if actorID == "" {
		actorID = "operator"
	}
	traceID := strings.TrimSpace(in.TraceID)
	if traceID == "" {
		traceID = id.New()
	}

	var created *pb.Task
	err = e.store.Write(ctx, func(tx *sql.Tx) error {
		existing, err := getTaskByIdempotency(ctx, tx, in.IdempotencyKey)
		if err == nil {
			created = existing
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}

		var lockMode string
		var expiresAt int64
		err = tx.QueryRowContext(ctx, `SELECT lock_mode, expires_at FROM session_leases WHERE session_id = ?`, in.SessionID).Scan(&lockMode, &expiresAt)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			if _, err := tx.ExecContext(ctx, `
INSERT INTO session_leases (session_id, updated_at) VALUES (?, ?)`, in.SessionID, now.UnixMilli()); err != nil {
				return fmt.Errorf("task: init lease: %w", err)
			}
		case err != nil:
			return fmt.Errorf("task: load lease: %w", err)
		case lockMode == "EXCLUSIVE_MUTATE" && expiresAt > now.UnixMilli():
			return ErrLeaseHeld
		}

		taskID := id.New()
		deadline := now.Add(defaultTaskTimeout)
		if _, err := tx.ExecContext(ctx, `
INSERT INTO tasks (task_id, idempotency_key, session_id, target_entity_id, precondition_json,
                   actor_id, actor_kind, actor_priority, fencing_token, capability_id, capability_version,
                   delivery_semantics, params_blob, params_type, state, deadline_at, version,
                   created_at, updated_at, trace_id)
VALUES (?, ?, ?, ?, '{}', ?, 'HUMAN', 1, 0, ?, ?, ?, ?, 'application/json', ?, ?, 1, ?, ?, ?)`,
			taskID, in.IdempotencyKey, in.SessionID, hostEntityID, actorID,
			capDesc.ID, capDesc.Version, deliveryShort(capDesc.Delivery), in.ParamsJSON,
			StateCreated, deadline.UnixMilli(), now.UnixMilli(), now.UnixMilli(), traceID); err != nil {
			return fmt.Errorf("task: insert: %w", err)
		}
		if err := appendTransition(ctx, tx, taskID, "", StateCreated, "task.created", actorID, traceID, now); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE tasks SET state = ?, version = version + 1, updated_at = ? WHERE task_id = ? AND state = ?`,
			StateQueued, now.UnixMilli(), taskID, StateCreated); err != nil {
			return fmt.Errorf("task: queue: %w", err)
		}
		if err := appendTransition(ctx, tx, taskID, StateCreated, StateQueued, "policy.allow", actorID, traceID, now); err != nil {
			return err
		}
		if err := appendTaskEvent(ctx, tx, taskID, in.SessionID, StateQueued, "", capDesc.ID, traceID, now); err != nil {
			return err
		}
		auditDetail, _ := json.Marshal(map[string]any{"capability_id": capDesc.ID, "session_id": in.SessionID})
		if err := store.AppendAudit(ctx, tx, traceID, "HUMAN", actorID, "task.create", "task", taskID, auditDetail, now.UnixMilli()); err != nil {
			return err
		}
		created, err = getTaskByID(ctx, tx, taskID)
		return err
	})
	if err != nil {
		return nil, err
	}
	return created, nil
}

func checkRoE(ips, allowedCIDRs []string) error {
	if len(ips) == 0 {
		return errors.New("task: session has no recorded IP; RoE scope cannot be verified")
	}
	if len(allowedCIDRs) == 0 {
		return errors.New("task: listener has no allowed CIDRs; default deny")
	}
	nets := make([]*net.IPNet, 0, len(allowedCIDRs))
	for _, cidr := range allowedCIDRs {
		_, network, err := net.ParseCIDR(strings.TrimSpace(cidr))
		if err != nil {
			return fmt.Errorf("task: invalid allowed CIDR %q: %w", cidr, err)
		}
		nets = append(nets, network)
	}
	for _, ipText := range ips {
		ip := net.ParseIP(strings.TrimSpace(ipText))
		if ip == nil {
			return fmt.Errorf("task: invalid session IP %q", ipText)
		}
		ok := false
		for _, n := range nets {
			if n.Contains(ip) {
				ok = true
				break
			}
		}
		if !ok {
			return fmt.Errorf("task: target IP %s is outside the listener RoE scope", ipText)
		}
	}
	return nil
}

// GetTask loads one task.
func (e *Engine) GetTask(ctx context.Context, taskID string) (*pb.Task, error) {
	return getTaskByID(ctx, e.store.DB(), taskID)
}

// ListTasks returns recent tasks, optionally filtered by session.
func (e *Engine) ListTasks(ctx context.Context, sessionID string, limit int) ([]*pb.Task, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	var rows *sql.Rows
	var err error
	if sessionID == "" {
		rows, err = e.store.DB().QueryContext(ctx, taskSelect+` ORDER BY created_at DESC LIMIT ?`, limit)
	} else {
		rows, err = e.store.DB().QueryContext(ctx, taskSelect+` WHERE session_id = ? ORDER BY created_at DESC LIMIT ?`, sessionID, limit)
	}
	if err != nil {
		return nil, fmt.Errorf("task: list: %w", err)
	}
	defer rows.Close()
	var out []*pb.Task
	for rows.Next() {
		t, err := scanTask(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// DispatchForSession returns queued tasks and marks them DISPATCHED.
func (e *Engine) DispatchForSession(ctx context.Context, sessionID string) ([]*pb.TaskDispatch, error) {
	now := e.now()
	var out []*pb.TaskDispatch
	err := e.store.Write(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `
SELECT task_id, capability_id, capability_version, delivery_semantics, params_blob, params_type,
       deadline_at, state, trace_id
FROM tasks
WHERE session_id = ? AND (
    state = ? OR (state = ? AND delivery_semantics = 'AT_LEAST_ONCE' AND updated_at <= ?)
)
ORDER BY created_at LIMIT ?`,
			sessionID, StateQueued, StateDispatched, now.Add(-redispatchGrace).UnixMilli(), maxTasksPerDispatch)
		if err != nil {
			return fmt.Errorf("task: select dispatch: %w", err)
		}
		type row struct {
			taskID, capID, capVersion, delivery, paramsType, state, traceID string
			params                                                          []byte
			deadline                                                        int64
		}
		var selected []row
		for rows.Next() {
			var r row
			if err := rows.Scan(&r.taskID, &r.capID, &r.capVersion, &r.delivery, &r.params, &r.paramsType,
				&r.deadline, &r.state, &r.traceID); err != nil {
				rows.Close()
				return fmt.Errorf("task: scan dispatch: %w", err)
			}
			selected = append(selected, r)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()

		for _, r := range selected {
			if r.state == StateQueued {
				res, err := tx.ExecContext(ctx, `
UPDATE tasks SET state = ?, version = version + 1, updated_at = ? WHERE task_id = ? AND state = ?`,
					StateDispatched, now.UnixMilli(), r.taskID, StateQueued)
				if err != nil {
					return fmt.Errorf("task: mark dispatched: %w", err)
				}
				if n, _ := res.RowsAffected(); n != 1 {
					continue
				}
				if err := appendTransition(ctx, tx, r.taskID, StateQueued, StateDispatched, "dispatched", "SYSTEM", r.traceID, now); err != nil {
					return err
				}
				if err := appendTaskEvent(ctx, tx, r.taskID, sessionID, StateDispatched, "", r.capID, r.traceID, now); err != nil {
					return err
				}
			} else {
				if _, err := tx.ExecContext(ctx, `UPDATE tasks SET updated_at = ? WHERE task_id = ?`, now.UnixMilli(), r.taskID); err != nil {
					return err
				}
			}
			out = append(out, &pb.TaskDispatch{
				TaskId: r.taskID, CapabilityId: r.capID, CapabilityVersion: r.capVersion,
				DeliverySemantics: deliveryFromShort(r.delivery), Params: r.params, ParamsType: r.paramsType,
				Deadline: timestamppb.New(time.UnixMilli(r.deadline).UTC()), Cancellable: true,
			})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// HandleResults validates implant results, commits state transitions and
// normalizes structured payloads into the world model, all in one transaction.
func (e *Engine) HandleResults(ctx context.Context, sessionID string, results []*pb.TaskResult) error {
	if len(results) == 0 {
		return nil
	}
	now := e.now()
	return e.store.Write(ctx, func(tx *sql.Tx) error {
		for _, res := range results {
			if res == nil || res.GetTaskId() == "" {
				continue
			}
			var taskSession, capabilityID, state, traceID string
			var version uint64
			var paramsBlob []byte
			err := tx.QueryRowContext(ctx, `
SELECT session_id, capability_id, state, trace_id, version, params_blob FROM tasks WHERE task_id = ?`, res.GetTaskId()).
				Scan(&taskSession, &capabilityID, &state, &traceID, &version, &paramsBlob)
			if errors.Is(err, sql.ErrNoRows) {
				continue
			}
			if err != nil {
				return fmt.Errorf("task: result load %s: %w", res.GetTaskId(), err)
			}
			if taskSession != sessionID {
				continue
			}
			if state != StateDispatched && state != StateRunning && state != StateQueued {
				continue
			}

			errCode := errorCodeShort(res.GetErrorCode())
			inlinePayload := res.GetPayload()
			storedPayload := res.GetPayload()
			resultArtifactID := ""
			if len(inlinePayload) > inlineResultLimit && e.blobs != nil {
				artifactID, _, putErr := e.blobs.Put(inlinePayload)
				if putErr != nil {
					return putErr
				}
				path, pathErr := e.blobs.Path(artifactID)
				if pathErr != nil {
					return pathErr
				}
				if _, err := tx.ExecContext(ctx, `
INSERT INTO blobs (artifact_id, size_bytes, mime_type, storage_path, summary, parse_status, created_by_task_id, created_at)
VALUES (?, ?, 'application/x-protobuf', ?, 'task result', 'PENDING', ?, ?)
ON CONFLICT(artifact_id) DO NOTHING`, artifactID, len(inlinePayload), path, res.GetTaskId(), now.UnixMilli()); err != nil {
					return fmt.Errorf("task: record blob: %w", err)
				}
				artifactIDPayload, _ := json.Marshal(map[string]any{
					"artifact_id": artifactID, "payload_type": res.GetPayloadType(), "size_bytes": len(inlinePayload),
				})
				inlinePayload = artifactIDPayload
				storedPayload = []byte{}
				resultArtifactID = artifactID
				if err := appendArtifactEvent(ctx, tx, artifactID, sessionID, res.GetTaskId(), traceID, now); err != nil {
					return err
				}
			}

			updated, err := tx.ExecContext(ctx, `
UPDATE tasks SET state = ?, error_code = ?, error_detail = ?, result_artifact_id = ?,
                result_payload = ?, result_payload_type = ?, version = version + 1, updated_at = ?
WHERE task_id = ? AND state = ?`,
				StateResultReceived, errCode, res.GetDetail(), resultArtifactID,
				storedPayload, res.GetPayloadType(), now.UnixMilli(), res.GetTaskId(), state)
			if err != nil {
				return fmt.Errorf("task: mark result received: %w", err)
			}
			if n, _ := updated.RowsAffected(); n != 1 {
				continue
			}
			if err := appendTransition(ctx, tx, res.GetTaskId(), state, StateResultReceived, "result.received", "IMPLANT", traceID, now); err != nil {
				return err
			}
			if err := appendTaskEvent(ctx, tx, res.GetTaskId(), sessionID, StateResultReceived, errCode, capabilityID, traceID, now); err != nil {
				return err
			}

			if errCode == "OK" {
				taint := true
				if capDesc, ok := capability.Lookup(capabilityID); ok {
					taint = capDesc.TaintOutput
				}
				if _, err := e.world.NormalizeResultTx(ctx, tx, worldmodel.ResultNormalization{
					SessionID: sessionID, TaskID: res.GetTaskId(), CapabilityID: capabilityID,
					Payload: inlinePayload, PayloadType: res.GetPayloadType(), TaintOutput: taint,
					TraceID: traceID, Now: now,
				}); err != nil {
					return fmt.Errorf("task: normalize %s: %w", res.GetTaskId(), err)
				}
			}
			if _, err := tx.ExecContext(ctx, `UPDATE tasks SET state = ?, version = version + 1, updated_at = ? WHERE task_id = ? AND state = ?`,
				StateNormalized, now.UnixMilli(), res.GetTaskId(), StateResultReceived); err != nil {
				return err
			}
			if err := appendTransition(ctx, tx, res.GetTaskId(), StateResultReceived, StateNormalized, "normalized", "SYSTEM", traceID, now); err != nil {
				return err
			}
			if err := appendTaskEvent(ctx, tx, res.GetTaskId(), sessionID, StateNormalized, errCode, capabilityID, traceID, now); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE tasks SET state = ?, version = version + 1, updated_at = ? WHERE task_id = ? AND state = ?`,
				StateCommitted, now.UnixMilli(), res.GetTaskId(), StateNormalized); err != nil {
				return err
			}
			if err := appendTransition(ctx, tx, res.GetTaskId(), StateNormalized, StateCommitted, "committed", "SYSTEM", traceID, now); err != nil {
				return err
			}
			if err := appendTaskEvent(ctx, tx, res.GetTaskId(), sessionID, StateCommitted, errCode, capabilityID, traceID, now); err != nil {
				return err
			}
			auditDetail, _ := json.Marshal(map[string]any{
				"task_id": res.GetTaskId(), "error_code": errCode, "capability_id": capabilityID,
			})
			if err := store.AppendAudit(ctx, tx, traceID, "SYSTEM", "task-engine", "task.result.commit", "task", res.GetTaskId(), auditDetail, now.UnixMilli()); err != nil {
				return err
			}
			if err := applyFootprintLifecycle(ctx, tx, sessionID, res.GetTaskId(), capabilityID, paramsBlob, errCode, traceID, now); err != nil {
				return err
			}
		}
		return nil
	})
}

const taskSelect = `
SELECT task_id, idempotency_key, session_id, target_entity_id, actor_id, actor_kind, actor_priority,
       fencing_token, capability_id, capability_version, delivery_semantics, params_blob, params_type,
       state, error_code, error_detail, result_artifact_id, approval_id, envelope_id, trace_id,
       deadline_at, version, created_at, updated_at, result_payload, result_payload_type
FROM tasks`

type rowScanner interface {
	Scan(dest ...any) error
}

type queryRower interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func scanTask(s rowScanner) (*pb.Task, error) {
	var (
		taskID, idem, sessionID, targetEntity, actorID, actorKind, capabilityID, capabilityVersion string
		delivery, paramsType, state, errorCode, errorDetail, resultArtifactID, approvalID          string
		envelopeID, traceID, resultPayloadType                                                     string
		params, resultPayload                                                                      []byte
		actorPriority, fencing                                                                     int64
		deadline, version, createdAt, updatedAt                                                    int64
	)
	if err := s.Scan(&taskID, &idem, &sessionID, &targetEntity, &actorID, &actorKind, &actorPriority,
		&fencing, &capabilityID, &capabilityVersion, &delivery, &params, &paramsType,
		&state, &errorCode, &errorDetail, &resultArtifactID, &approvalID, &envelopeID, &traceID,
		&deadline, &version, &createdAt, &updatedAt, &resultPayload, &resultPayloadType); err != nil {
		return nil, err
	}
	return &pb.Task{
		TaskId: taskID, IdempotencyKey: idem, SessionId: sessionID, TargetEntityId: targetEntity,
		Actor:         &pb.Actor{ActorId: actorID, Kind: actorKindFromShort(actorKind), Priority: uint32(actorPriority)},
		ActorPriority: uint32(actorPriority), FencingToken: uint64(fencing),
		CapabilityId: capabilityID, CapabilityVersion: capabilityVersion,
		DeliverySemantics: deliveryFromShort(delivery), Params: params, ParamsType: paramsType,
		State: stateFromShort(state), ErrorCode: errorCodeFromShort(errorCode), ErrorDetail: errorDetail,
		ResultArtifactId: resultArtifactID, ApprovalId: approvalID, EnvelopeId: envelopeID,
		TraceId: traceID, Deadline: timestamppb.New(time.UnixMilli(deadline).UTC()),
		Version: uint64(version), CreatedAt: timestamppb.New(time.UnixMilli(createdAt).UTC()),
		UpdatedAt:     timestamppb.New(time.UnixMilli(updatedAt).UTC()),
		ResultPayload: resultPayload, ResultPayloadType: resultPayloadType,
	}, nil
}

func getTaskByID(ctx context.Context, q queryRower, taskID string) (*pb.Task, error) {
	t, err := scanTask(q.QueryRowContext(ctx, taskSelect+` WHERE task_id = ?`, taskID))
	if err != nil {
		return nil, fmt.Errorf("task: get %s: %w", taskID, err)
	}
	return t, nil
}

func getTaskByIdempotency(ctx context.Context, q queryRower, key string) (*pb.Task, error) {
	t, err := scanTask(q.QueryRowContext(ctx, taskSelect+` WHERE idempotency_key = ?`, key))
	if err != nil {
		return nil, err
	}
	return t, nil
}

func appendTransition(ctx context.Context, tx *sql.Tx, taskID, from, to, reason, actorID, traceID string, now time.Time) error {
	_, err := tx.ExecContext(ctx, `
INSERT INTO task_transitions (transition_id, task_id, from_state, to_state, reason, actor_id, trace_id, occurred_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		id.New(), taskID, from, to, reason, actorID, traceID, now.UnixMilli())
	if err != nil {
		return fmt.Errorf("task: append transition: %w", err)
	}
	return nil
}

func appendTaskEvent(ctx context.Context, tx *sql.Tx, taskID, sessionID, state, errorCode, capabilityID, traceID string, now time.Time) error {
	payload, _ := json.Marshal(map[string]any{
		"task_id": taskID, "session_id": sessionID, "state": state,
		"error_code": errorCode, "capability_id": capabilityID,
	})
	_, err := store.AppendOutbox(ctx, tx, "task.state_changed", "task", taskID, traceID, payload, now.UnixMilli())
	return err
}

func appendArtifactEvent(ctx context.Context, tx *sql.Tx, artifactID, sessionID, taskID, traceID string, now time.Time) error {
	payload, _ := json.Marshal(map[string]any{
		"artifact_id": artifactID, "session_id": sessionID, "task_id": taskID,
	})
	_, err := store.AppendOutbox(ctx, tx, "artifact.created", "artifact", artifactID, traceID, payload, now.UnixMilli())
	return err
}

// ListTasksByTrace returns tasks linked to one TraceID.
func (e *Engine) ListTasksByTrace(ctx context.Context, traceID string) ([]*pb.Task, error) {
	rows, err := e.store.DB().QueryContext(ctx, taskSelect+` WHERE trace_id = ? ORDER BY created_at`, traceID)
	if err != nil {
		return nil, fmt.Errorf("task: list by trace: %w", err)
	}
	defer rows.Close()
	var out []*pb.Task
	for rows.Next() {
		t, err := scanTask(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// ListTransitionsByTrace returns the state-transition ledger for one TraceID.
func (e *Engine) ListTransitionsByTrace(ctx context.Context, traceID string) ([]*pb.TaskTransition, error) {
	rows, err := e.store.DB().QueryContext(ctx, `
SELECT transition_id, task_id, from_state, to_state, reason, actor_id, trace_id, occurred_at
FROM task_transitions WHERE trace_id = ? ORDER BY occurred_at, transition_id`, traceID)
	if err != nil {
		return nil, fmt.Errorf("task: list transitions: %w", err)
	}
	defer rows.Close()
	var out []*pb.TaskTransition
	for rows.Next() {
		var id, taskID, from, to, reason, actorID, tr string
		var occurred int64
		if err := rows.Scan(&id, &taskID, &from, &to, &reason, &actorID, &tr, &occurred); err != nil {
			return nil, err
		}
		out = append(out, &pb.TaskTransition{
			TransitionId: id, TaskId: taskID,
			FromState: stateFromShort(from), ToState: stateFromShort(to),
			Reason: reason, ActorId: actorID, TraceId: tr,
			OccurredAt: timestamppb.New(time.UnixMilli(occurred).UTC()),
		})
	}
	return out, rows.Err()
}

// applyFootprintLifecycle registers a cleanup obligation for state-changing
// capabilities and verifies cleanup when the matching rm task commits.
func applyFootprintLifecycle(ctx context.Context, tx *sql.Tx, sessionID, taskID, capabilityID string, paramsJSON []byte, errCode, traceID string, now time.Time) error {
	if errCode != "OK" {
		return nil
	}
	var params struct {
		Path string `json:"path"`
	}
	if err := json.Unmarshal(paramsJSON, &params); err != nil || params.Path == "" {
		return nil
	}
	switch capabilityID {
	case "linux.upload", "linux.upload_chunk":
		var pending int
		if err := tx.QueryRowContext(ctx, `
SELECT COUNT(1) FROM footprints WHERE session_id = ? AND target = ? AND status = 'PENDING_CLEANUP'`,
			sessionID, params.Path).Scan(&pending); err != nil {
			return fmt.Errorf("task: check pending footprint: %w", err)
		}
		if pending > 0 {
			return nil
		}
		var hostEntityID string
		_ = tx.QueryRowContext(ctx, `SELECT host_entity_id FROM sessions WHERE session_id = ?`, sessionID).Scan(&hostEntityID)
		cleanupParams, _ := json.Marshal(map[string]string{"path": params.Path})
		footprintID := id.New()
		if _, err := tx.ExecContext(ctx, `
INSERT INTO footprints (footprint_id, session_id, host_entity_id, task_id, kind, target,
                        cleanup_capability_id, cleanup_params_json, status, created_at)
VALUES (?, ?, ?, ?, 'FILE', ?, 'linux.rm', ?, 'PENDING_CLEANUP', ?)`,
			footprintID, sessionID, hostEntityID, taskID, params.Path, string(cleanupParams), now.UnixMilli()); err != nil {
			return fmt.Errorf("task: record footprint: %w", err)
		}
		payload, _ := json.Marshal(map[string]any{
			"footprint_id": footprintID, "session_id": sessionID,
			"target": params.Path, "task_id": taskID,
		})
		if _, err := store.AppendOutbox(ctx, tx, "footprint.created", "footprint", footprintID, traceID, payload, now.UnixMilli()); err != nil {
			return err
		}
	case "linux.rm":
		res, err := tx.ExecContext(ctx, `
UPDATE footprints SET status = 'VERIFIED_CLEANED', cleaned_at = ?
WHERE session_id = ? AND target = ? AND status = 'PENDING_CLEANUP'`,
			now.UnixMilli(), sessionID, params.Path)
		if err != nil {
			return fmt.Errorf("task: verify footprint cleanup: %w", err)
		}
		if n, _ := res.RowsAffected(); n > 0 {
			payload, _ := json.Marshal(map[string]any{
				"session_id": sessionID, "target": params.Path, "cleaned": n,
			})
			if _, err := store.AppendOutbox(ctx, tx, "footprint.cleaned", "footprint", params.Path, traceID, payload, now.UnixMilli()); err != nil {
				return err
			}
		}
	}
	return nil
}
