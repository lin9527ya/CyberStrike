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

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/blob"
	"github.com/cyberstrike/cyberstrike/internal/capability"
	"github.com/cyberstrike/cyberstrike/internal/hbpolicy"
	"github.com/cyberstrike/cyberstrike/internal/id"
	"github.com/cyberstrike/cyberstrike/internal/policy"
	"github.com/cyberstrike/cyberstrike/internal/store"
	"github.com/cyberstrike/cyberstrike/internal/worldmodel"
)

const (
	defaultTaskTimeout  = 2 * time.Minute
	redispatchGrace     = 3 * time.Second
	inlineResultLimit   = 16 * 1024
	maxTasksPerDispatch = 8
)

func taskDeadlineWindow(sleepSec, jitterPct, longTailPct uint32) time.Duration {
	pollWindow := hbpolicy.MaxInterval(sleepSec, jitterPct, longTailPct)
	window := 2 * pollWindow
	if window < defaultTaskTimeout {
		return defaultTaskTimeout
	}
	return window
}

// ErrLeaseHeld is returned when an active lease conflicts with a new task.
var ErrLeaseHeld = errors.New("task: session is under an active lease")

// CreateInput is one idempotent task submission.
type CreateInput struct {
	SessionID      string
	CapabilityID   string
	ParamsJSON     []byte
	IdempotencyKey string
	TraceID        string
	ActorID        string
	ActorKind      pb.ActorKind
	ActorPriority  uint32
	Force          bool
	EnvelopeID     string
	FencingToken   uint64
}

// ResultEvent summarizes a task result processed by HandleResults. Observers
// are invoked after the result transaction commits, so they may perform their
// own Store.Write calls without deadlocking the single-writer store.
type ResultEvent struct {
	TaskID       string
	SessionID    string
	CapabilityID string
	ActorID      string
	TraceID      string
	ParamsJSON   []byte
	FinalState   string
	ErrorCode    string
	ErrorDetail  string
	Payload      []byte
	PayloadType  string
}

// ResultObserver receives committed task result events.
type ResultObserver func(ctx context.Context, ev ResultEvent)

// Engine owns task lifecycle writes.
type Engine struct {
	store          *store.Store
	world          *worldmodel.Service
	blobs          *blob.Store
	now            func() time.Time
	policyHolder   *policy.Holder
	resultObserver ResultObserver
}

// SetResultObserver installs an optional callback invoked after HandleResults
// commits each accepted result. Call it once during startup.
func (e *Engine) SetResultObserver(fn ResultObserver) {
	if e != nil {
		e.resultObserver = fn
	}
}

func New(s *store.Store, w *worldmodel.Service, b *blob.Store) *Engine {
	eng := &Engine{store: s, world: w, blobs: b, now: func() time.Time { return time.Now().UTC() }}
	if p, err := policy.DefaultEngine(); err == nil {
		eng.policyHolder = policy.NewHolder(p)
	}
	return eng
}

// Create validates the capability contract, runs the deterministic policy
// pipeline and persists an idempotent task. RoE hard denials and OPSEC denies
// are persisted as REJECTED_POLICY with a structured PolicyVerdict; high-noise
// actions without a valid envelope are persisted as PENDING_APPROVAL.
func (e *Engine) Create(ctx context.Context, in CreateInput) (*pb.Task, error) {
	if strings.TrimSpace(in.SessionID) == "" {
		return nil, errors.New("task: session_id required")
	}
	if strings.TrimSpace(in.IdempotencyKey) == "" {
		return nil, errors.New("task: idempotency_key required")
	}
	// Fast path: idempotent replay returns the original task even if its
	// policy state was already decided.
	if existing, err := getTaskByIdempotency(ctx, e.store.DB(), in.IdempotencyKey); err == nil {
		return existing, nil
	} else if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	params := in.ParamsJSON
	if len(strings.TrimSpace(string(params))) == 0 {
		params = []byte("{}")
	}
	in.ParamsJSON = params
	actorKind := in.ActorKind
	if actorKind == pb.ActorKind_ACTOR_KIND_UNSPECIFIED {
		actorKind = pb.ActorKind_ACTOR_KIND_HUMAN
	}
	if in.Force && actorKind != pb.ActorKind_ACTOR_KIND_HUMAN {
		return nil, errors.New("task: force is only allowed for human operators")
	}
	prep, err := e.prepareEval(ctx, EvalRequest{
		SessionID: in.SessionID, CapabilityID: in.CapabilityID, ParamsJSON: params,
		ActorID: in.ActorID, ActorKind: actorKind, ActorPriority: in.ActorPriority,
		Force: in.Force, EnvelopeID: in.EnvelopeID,
	})
	if err != nil {
		return nil, err
	}
	now := e.now()
	actorID := strings.TrimSpace(in.ActorID)
	if actorID == "" {
		actorID = "operator"
	}
	traceID := strings.TrimSpace(in.TraceID)
	if traceID == "" {
		traceID = id.New()
	}
	capDesc := prep.CapDesc
	verdict := prep.Verdict
	verdictJSON, err := protojson.Marshal(verdict)
	if err != nil {
		return nil, err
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
		needsExclusive := capDesc.MutatesState || capDesc.NoiseTier >= 3 ||
			capDesc.LeaseMode == pb.LeaseMode_LEASE_MODE_EXCLUSIVE_MUTATE
		if err := e.checkLeaseForTaskTx(ctx, tx, in.SessionID, actorID, actorKindString(actorKind),
			prep.Input.Actor.Priority, in.FencingToken, needsExclusive, now); err != nil {
			return err
		}
		guardJSON, err := makePreconditionGuards(ctx, tx, prep.Session.HostEntityID, capDesc, prep.Engine, now)
		if err != nil {
			return err
		}
		taskID := id.New()
		// An operator work window can keep the implant asleep outside its
		// window: shift the deadline by the off-window gap so the standard
		// execution window still remains once the next window opens.
		deadline := now.Add(hbpolicy.ParseAndGap(prep.Session.WorkWindow, now) +
			taskDeadlineWindow(prep.Session.SleepSec, prep.Session.JitterPct, prep.Session.LongTailPct))
		actorPriority := prep.Input.Actor.Priority
		var approvalID string
		if _, err := tx.ExecContext(ctx, `
INSERT INTO tasks (task_id, idempotency_key, session_id, target_entity_id, precondition_json,
                   actor_id, actor_kind, actor_priority, fencing_token, capability_id, capability_version,
                   delivery_semantics, params_blob, params_type, state, deadline_at, version,
                   created_at, updated_at, trace_id, approval_id, envelope_id, policy_verdict_json)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'application/json', ?, ?, 1, ?, ?, ?, ?, ?, ?)`,
			taskID, in.IdempotencyKey, in.SessionID, prep.Session.HostEntityID, string(guardJSON),
			actorID, actorKindShort(actorKind), actorPriority, in.FencingToken,
			capDesc.ID, capDesc.Version, deliveryShort(capDesc.Delivery), params,
			StateCreated, deadline.UnixMilli(), now.UnixMilli(), now.UnixMilli(), traceID,
			"", in.EnvelopeID, string(verdictJSON)); err != nil {
			return fmt.Errorf("task: insert: %w", err)
		}
		if err := appendTransition(ctx, tx, taskID, "", StateCreated, "task.created", actorID, traceID, now); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE tasks SET state = ?, version = version + 1, updated_at = ? WHERE task_id = ? AND state = ?`,
			StatePolicyEval, now.UnixMilli(), taskID, StateCreated); err != nil {
			return fmt.Errorf("task: policy eval: %w", err)
		}
		if err := appendTransition(ctx, tx, taskID, StateCreated, StatePolicyEval, "policy.evaluate", actorID, traceID, now); err != nil {
			return err
		}

		finalState := StateQueued
		transitionReason := "policy.allow"
		switch verdict.Verdict {
		case pb.PolicyVerdictKind_POLICY_VERDICT_KIND_ALLOW:
		case pb.PolicyVerdictKind_POLICY_VERDICT_KIND_ALLOW_WITH_WARNING:
			transitionReason = "policy.allow_with_warning"
		case pb.PolicyVerdictKind_POLICY_VERDICT_KIND_REQUIRE_HITL:
			finalState = StatePendingApproval
			transitionReason = "policy.require_hitl"
			approvalID = id.New()
		case pb.PolicyVerdictKind_POLICY_VERDICT_KIND_DENY_WITH_ALTERNATIVE,
			pb.PolicyVerdictKind_POLICY_VERDICT_KIND_HARD_DENY:
			finalState = StateRejectedPolicy
			transitionReason = "policy.rejected"
		default:
			finalState = StateRejectedPolicy
			transitionReason = "policy.invalid_verdict"
		}
		// Target rate locks declared by the capability are enforced atomically
		// with task creation: active locks gate holder identity and the
		// per-window request budget before the task is queued/awaiting HITL.
		if finalState == StateQueued || finalState == StatePendingApproval {
			if err := consumeTargetLocksTx(ctx, tx, capDesc, params, actorID, now.UnixMilli()); err != nil {
				return err
			}
		}
		if finalState == StatePendingApproval {
			if _, err := tx.ExecContext(ctx, `
INSERT INTO approvals (approval_id, task_id, session_id, capability_id, state, requested_by, requested_at)
VALUES (?, ?, ?, ?, 'PENDING', ?, ?)`, approvalID, taskID, in.SessionID, capDesc.ID, actorID, now.UnixMilli()); err != nil {
				return fmt.Errorf("task: create approval: %w", err)
			}
		}
		if _, err := tx.ExecContext(ctx, `
UPDATE tasks SET state = ?, approval_id = ?, error_detail = ?, version = version + 1, updated_at = ?
WHERE task_id = ? AND state = ?`,
			finalState, approvalID, verdict.Reason, now.UnixMilli(), taskID, StatePolicyEval); err != nil {
			return fmt.Errorf("task: apply policy: %w", err)
		}
		if err := appendTransition(ctx, tx, taskID, StatePolicyEval, finalState, transitionReason, actorID, traceID, now); err != nil {
			return err
		}
		if err := appendTaskEvent(ctx, tx, taskID, in.SessionID, finalState, "", capDesc.ID, traceID, now); err != nil {
			return err
		}
		if finalState == StateQueued {
			if err := consumeEnvelopeTx(ctx, tx, prep.Envelope, capDesc, now); err != nil {
				return err
			}
			if prep.Input.Actor.IsHuman && prep.Input.Actor.Force &&
				verdict.Track == pb.PolicyTrack_POLICY_TRACK_OPSEC {
				if _, err := tx.ExecContext(ctx, `
UPDATE canonical_nodes SET state_dirty = 1, updated_at = ? WHERE entity_id = ?`,
					now.UnixMilli(), prep.Session.HostEntityID); err != nil {
					return err
				}
			}
		}
		if finalState == StatePendingApproval {
			payload, _ := json.Marshal(map[string]any{
				"approval_id": approvalID, "task_id": taskID, "session_id": in.SessionID,
				"capability_id": capDesc.ID, "verdict": verdict.Verdict.String(),
				"matched_rule_id": verdict.MatchedRuleId, "reason": verdict.Reason,
			})
			if _, err := store.AppendOutbox(ctx, tx, "approval.requested", "task", taskID, traceID, payload, now.UnixMilli()); err != nil {
				return err
			}
		}
		auditDetail, _ := json.Marshal(map[string]any{
			"capability_id": capDesc.ID, "session_id": in.SessionID, "state": finalState,
			"verdict": verdict.Verdict.String(), "matched_rule_id": verdict.MatchedRuleId,
			"envelope_id": in.EnvelopeID, "fencing_token": in.FencingToken, "force": in.Force,
		})
		if err := store.AppendAudit(ctx, tx, traceID, actorKindString(actorKind), actorID,
			"task.create", "task", taskID, auditDetail, now.UnixMilli()); err != nil {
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
		var sessionState string
		err := tx.QueryRowContext(ctx, `SELECT state FROM sessions WHERE session_id = ?`, sessionID).Scan(&sessionState)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("task: dispatch session state: %w", err)
		}
		if sessionState != "ONLINE" {
			return nil
		}
		rows, err := tx.QueryContext(ctx, `
SELECT task_id, capability_id, capability_version, delivery_semantics, params_blob, params_type,
       deadline_at, state, trace_id, precondition_json, target_entity_id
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
			guardJSON, targetEntityID                                       string
			params                                                          []byte
			deadline                                                        int64
		}
		var selected []row
		for rows.Next() {
			var r row
			if err := rows.Scan(&r.taskID, &r.capID, &r.capVersion, &r.delivery, &r.params, &r.paramsType,
				&r.deadline, &r.state, &r.traceID, &r.guardJSON, &r.targetEntityID); err != nil {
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

		eng := e.policyEngine()
		for _, r := range selected {
			if r.state == StateQueued {
				ok, why, err := verifyPreconditionGuards(ctx, tx, r.guardJSON, eng, false)
				if err != nil {
					return err
				}
				if !ok {
					detail := "precondition invalid before dispatch: " + why
					if _, err := tx.ExecContext(ctx, `
UPDATE tasks SET state = ?, error_detail = ?, version = version + 1, updated_at = ?
WHERE task_id = ? AND state = ?`, StateInvalidatedStale, detail, now.UnixMilli(), r.taskID, StateQueued); err != nil {
						return fmt.Errorf("task: invalidate stale: %w", err)
					}
					if err := appendTransition(ctx, tx, r.taskID, StateQueued, StateInvalidatedStale, detail, "SYSTEM", r.traceID, now); err != nil {
						return err
					}
					if err := appendTaskEvent(ctx, tx, r.taskID, sessionID, StateInvalidatedStale, "", r.capID, r.traceID, now); err != nil {
						return err
					}
					continue
				}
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
			interactiveBoost := false
			if capDesc, ok := capability.Lookup(r.capID); ok {
				interactiveBoost = capDesc.Behaviors["requires_interactive_boost"]
			}
			out = append(out, &pb.TaskDispatch{
				TaskId: r.taskID, CapabilityId: r.capID, CapabilityVersion: r.capVersion,
				DeliverySemantics: deliveryFromShort(r.delivery), Params: r.params, ParamsType: r.paramsType,
				Deadline: timestamppb.New(time.UnixMilli(r.deadline).UTC()), Cancellable: true,
				InteractiveBoost: interactiveBoost,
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
	var events []ResultEvent
	err := e.store.Write(ctx, func(tx *sql.Tx) error {
		for _, res := range results {
			if res == nil || res.GetTaskId() == "" {
				continue
			}
			var taskSession, capabilityID, state, traceID, actorID string
			var version uint64
			var paramsBlob []byte
			err := tx.QueryRowContext(ctx, `
SELECT session_id, capability_id, state, trace_id, version, params_blob, actor_id FROM tasks WHERE task_id = ?`, res.GetTaskId()).
				Scan(&taskSession, &capabilityID, &state, &traceID, &version, &paramsBlob, &actorID)
			if errors.Is(err, sql.ErrNoRows) {
				continue
			}
			if err != nil {
				return fmt.Errorf("task: result load %s: %w", res.GetTaskId(), err)
			}
			if taskSession != sessionID {
				continue
			}
			if state != StateDispatched && state != StateRunning &&
				state != StateProbingTarget && state != StateCancelRequested {
				continue
			}
			originalState := state
			errCode := errorCodeShort(res.GetErrorCode())
			finalState := StateCommitted
			if originalState == StateCancelRequested {
				finalState = StateCompletedAfterCancel
			}
			if errCode != "OK" && finalState != StateCompletedAfterCancel {
				finalState = StateFailed
			}

			inlinePayload := res.GetPayload()
			storedPayload := res.GetPayload()
			if storedPayload == nil {
				// SQLite binds a nil []byte as NULL, which violates the NOT NULL
				// result_payload column for error results without a payload.
				storedPayload = []byte{}
			}
			resultArtifactID := ""
			normalizePayload := res.GetPayload()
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

			if errCode == "OK" && len(normalizePayload) > 0 {
				taint := true
				if capDesc, ok := capability.Lookup(capabilityID); ok {
					taint = capDesc.TaintOutput
				}
				if _, err := e.world.NormalizeResultTx(ctx, tx, worldmodel.ResultNormalization{
					SessionID: sessionID, TaskID: res.GetTaskId(), CapabilityID: capabilityID,
					Payload: normalizePayload, PayloadType: res.GetPayloadType(), TaintOutput: taint,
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
				finalState, now.UnixMilli(), res.GetTaskId(), StateNormalized); err != nil {
				return err
			}
			finalReason := "committed"
			switch finalState {
			case StateCompletedAfterCancel:
				finalReason = "completed_after_cancel"
			case StateFailed:
				finalReason = "failed"
			}
			if err := appendTransition(ctx, tx, res.GetTaskId(), StateNormalized, finalState, finalReason, "SYSTEM", traceID, now); err != nil {
				return err
			}
			if err := appendTaskEvent(ctx, tx, res.GetTaskId(), sessionID, finalState, errCode, capabilityID, traceID, now); err != nil {
				return err
			}
			auditDetail, _ := json.Marshal(map[string]any{
				"task_id": res.GetTaskId(), "error_code": errCode, "capability_id": capabilityID,
				"final_state": finalState,
			})
			if err := store.AppendAudit(ctx, tx, traceID, "SYSTEM", "task-engine", "task.result.commit", "task", res.GetTaskId(), auditDetail, now.UnixMilli()); err != nil {
				return err
			}
			if err := applyFootprintLifecycle(ctx, tx, sessionID, res.GetTaskId(), capabilityID, paramsBlob, errCode, traceID, now); err != nil {
				return err
			}
			events = append(events, ResultEvent{
				TaskID: res.GetTaskId(), SessionID: sessionID, CapabilityID: capabilityID,
				ActorID: actorID, TraceID: traceID, ParamsJSON: paramsBlob,
				FinalState: finalState, ErrorCode: errCode, ErrorDetail: res.GetDetail(),
				Payload: res.GetPayload(), PayloadType: res.GetPayloadType(),
			})
		}
		return nil
	})
	if err != nil {
		return err
	}
	if e.resultObserver != nil {
		for _, ev := range events {
			e.resultObserver(ctx, ev)
		}
	}
	return nil
}

const taskSelect = `
SELECT task_id, idempotency_key, session_id, target_entity_id, actor_id, actor_kind, actor_priority,
       fencing_token, capability_id, capability_version, delivery_semantics, params_blob, params_type,
       state, error_code, error_detail, result_artifact_id, approval_id, envelope_id, trace_id,
       deadline_at, version, created_at, updated_at, result_payload, result_payload_type,
       precondition_json, policy_verdict_json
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
		preconditionJSON, policyVerdictJSON                                                        string
		params, resultPayload                                                                      []byte
		actorPriority, fencing                                                                     int64
		deadline, version, createdAt, updatedAt                                                    int64
	)
	if err := s.Scan(&taskID, &idem, &sessionID, &targetEntity, &actorID, &actorKind, &actorPriority,
		&fencing, &capabilityID, &capabilityVersion, &delivery, &params, &paramsType,
		&state, &errorCode, &errorDetail, &resultArtifactID, &approvalID, &envelopeID, &traceID,
		&deadline, &version, &createdAt, &updatedAt, &resultPayload, &resultPayloadType,
		&preconditionJSON, &policyVerdictJSON); err != nil {
		return nil, err
	}
	guards := &pb.PreconditionGuards{}
	if strings.TrimSpace(preconditionJSON) != "" && preconditionJSON != "{}" {
		_ = (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal([]byte(preconditionJSON), guards)
	}
	verdict := &pb.PolicyVerdict{}
	if strings.TrimSpace(policyVerdictJSON) != "" && policyVerdictJSON != "{}" {
		_ = (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal([]byte(policyVerdictJSON), verdict)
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
		PreconditionGuards: guards, PolicyVerdict: verdict,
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

// TaskAcceptsResult reports whether taskID belongs to sessionID and is in a
// state HandleResults still accepts. Streamed blob transfer finalization uses
// it before spending work on a payload for an already-terminal task.
func (e *Engine) TaskAcceptsResult(ctx context.Context, taskID, sessionID string) (bool, error) {
	var taskSession, state string
	err := e.store.DB().QueryRowContext(ctx, `SELECT session_id, state FROM tasks WHERE task_id = ?`, taskID).
		Scan(&taskSession, &state)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("task: accept check %s: %w", taskID, err)
	}
	if taskSession != sessionID {
		return false, nil
	}
	switch state {
	case StateDispatched, StateRunning, StateProbingTarget, StateCancelRequested:
		return true, nil
	}
	return false, nil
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

// resolveCleanupParams expands cleanup_param_map templates such as
// {{params.path}} against the successful task's params. Any unresolved
// placeholder means no footprint is registered for this task.
func resolveCleanupParams(template map[string]string, paramsJSON []byte) map[string]string {
	if len(template) == 0 {
		return nil
	}
	var params map[string]any
	if err := json.Unmarshal(paramsJSON, &params); err != nil {
		return nil
	}
	out := make(map[string]string, len(template))
	for key, tmpl := range template {
		val := strings.TrimSpace(tmpl)
		if strings.HasPrefix(val, "{{params.") && strings.HasSuffix(val, "}}") {
			paramKey := strings.TrimSpace(val[len("{{params.") : len(val)-2])
			raw, ok := params[paramKey]
			if !ok || raw == nil {
				return nil
			}
			switch v := raw.(type) {
			case string:
				if strings.TrimSpace(v) == "" {
					return nil
				}
				out[key] = v
			default:
				encoded, err := json.Marshal(v)
				if err != nil {
					return nil
				}
				out[key] = string(encoded)
			}
		} else {
			out[key] = tmpl
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func jsonObjectEqual(a, b string) bool {
	var ma, mb map[string]any
	if json.Unmarshal([]byte(a), &ma) != nil || json.Unmarshal([]byte(b), &mb) != nil {
		return a == b
	}
	if len(ma) != len(mb) {
		return false
	}
	for k, va := range ma {
		vb, ok := mb[k]
		if !ok {
			return false
		}
		aJSON, _ := json.Marshal(va)
		bJSON, _ := json.Marshal(vb)
		if string(aJSON) != string(bJSON) {
			return false
		}
	}
	return true
}

// applyFootprintLifecycle is driven by the capability manifest:
//   - mutating capabilities resolve footprint.cleanup_param_map and register a
//     pending footprint bound to cleanup_recipe_id
//   - cleanup capabilities (footprint_kind CLEANUP) verify matching pending
//     footprints using their exact cleanup params JSON
func applyFootprintLifecycle(ctx context.Context, tx *sql.Tx, sessionID, taskID, capabilityID string, paramsJSON []byte, errCode, traceID string, now time.Time) error {
	if errCode != "OK" {
		return nil
	}
	capDesc, ok := capability.Lookup(capabilityID)
	if !ok {
		return nil
	}
	// Cleanup primitive: mark matching pending footprints as verified.
	if capDesc.FootprintKind == "CLEANUP" || (capDesc.CleanupRecipeID != "" && capDesc.CleanupRecipeID == capDesc.ID) {
		rows, err := tx.QueryContext(ctx, `
SELECT footprint_id, cleanup_params_json, target FROM footprints
WHERE session_id = ? AND cleanup_capability_id = ? AND status = 'PENDING_CLEANUP'`,
			sessionID, capDesc.ID)
		if err != nil {
			return fmt.Errorf("task: load pending footprints: %w", err)
		}
		type pending struct{ id, params, target string }
		var matches []pending
		for rows.Next() {
			var p pending
			if err := rows.Scan(&p.id, &p.params, &p.target); err != nil {
				rows.Close()
				return err
			}
			if jsonObjectEqual(p.params, string(paramsJSON)) {
				matches = append(matches, p)
			}
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
		for _, m := range matches {
			if _, err := tx.ExecContext(ctx, `
UPDATE footprints SET status = 'VERIFIED_CLEANED', cleaned_at = ? WHERE footprint_id = ? AND status = 'PENDING_CLEANUP'`,
				now.UnixMilli(), m.id); err != nil {
				return fmt.Errorf("task: verify footprint cleanup: %w", err)
			}
			payload, _ := json.Marshal(map[string]any{
				"footprint_id": m.id, "session_id": sessionID, "target": m.target,
				"cleanup_capability_id": capDesc.ID,
			})
			if _, err := store.AppendOutbox(ctx, tx, "footprint.cleaned", "footprint", m.id, traceID, payload, now.UnixMilli()); err != nil {
				return err
			}
		}
		return nil
	}
	if !capDesc.MutatesState || capDesc.CleanupRecipeID == "" {
		return nil
	}
	resolved := resolveCleanupParams(capDesc.CleanupParamMap, paramsJSON)
	if resolved == nil {
		return nil
	}
	cleanupBytes, err := json.Marshal(resolved)
	if err != nil {
		return err
	}
	cleanupJSON := string(cleanupBytes)
	target := resolved["path"]
	if target == "" {
		target = cleanupJSON
	}
	var pending int
	if err := tx.QueryRowContext(ctx, `
SELECT COUNT(1) FROM footprints
WHERE session_id = ? AND cleanup_capability_id = ? AND cleanup_params_json = ? AND status = 'PENDING_CLEANUP'`,
		sessionID, capDesc.CleanupRecipeID, cleanupJSON).Scan(&pending); err != nil {
		return fmt.Errorf("task: check pending footprint: %w", err)
	}
	if pending > 0 {
		return nil
	}
	var hostEntityID string
	_ = tx.QueryRowContext(ctx, `SELECT host_entity_id FROM sessions WHERE session_id = ?`, sessionID).Scan(&hostEntityID)
	footprintID := id.New()
	kind := capDesc.FootprintKind
	if kind == "" {
		kind = "STATE"
	}
	if _, err := tx.ExecContext(ctx, `
INSERT INTO footprints (footprint_id, session_id, host_entity_id, task_id, kind, target,
                        cleanup_capability_id, cleanup_params_json, status, created_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'PENDING_CLEANUP', ?)`,
		footprintID, sessionID, hostEntityID, taskID, kind, target,
		capDesc.CleanupRecipeID, cleanupJSON, now.UnixMilli()); err != nil {
		return fmt.Errorf("task: record footprint: %w", err)
	}
	payload, _ := json.Marshal(map[string]any{
		"footprint_id": footprintID, "session_id": sessionID, "target": target,
		"task_id": taskID, "cleanup_capability_id": capDesc.CleanupRecipeID,
	})
	if _, err := store.AppendOutbox(ctx, tx, "footprint.created", "footprint", footprintID, traceID, payload, now.UnixMilli()); err != nil {
		return err
	}
	return nil
}
