package task

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/store"
)

// SessionTouchResult reports the state reconciliation triggered by one
// authenticated poll.
type SessionTouchResult struct {
	SessionID       string
	Resumed         bool
	PreviouslyLost  bool
	ProbesEnqueued  int
	CancelsEnqueued int
}

// LostSessionResult summarizes terminal convergence for one offline session.
type LostSessionResult struct {
	SessionID      string
	Converged      bool
	CancelledTasks int
	UncertainTasks int
	LeaseReclaimed bool
	FencingToken   uint64
}

func appendSessionLifecycleEvent(ctx context.Context, tx *sql.Tx, topic, sessionID string,
	payload map[string]any, now time.Time) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	if _, err := store.AppendOutbox(ctx, tx, topic, "session", sessionID, "", raw, now.UnixMilli()); err != nil {
		return err
	}
	return store.AppendAudit(ctx, tx, "", "SYSTEM", "lifecycle", topic, "session", sessionID, raw, now.UnixMilli())
}

// TouchSession records an authenticated poll. If the session was suspended,
// it atomically returns it online and reconciles still-in-flight tasks before
// any new queued work is dispatched. A session that previously crossed the
// lost threshold comes back online without resurrecting terminal tasks.
func (e *Engine) TouchSession(ctx context.Context, sessionID string, now time.Time) (SessionTouchResult, error) {
	result := SessionTouchResult{SessionID: sessionID}
	nowMS := now.UnixMilli()
	err := e.store.Write(ctx, func(tx *sql.Tx) error {
		var state string
		var lostAt int64
		err := tx.QueryRowContext(ctx, `SELECT state, lost_at FROM sessions WHERE session_id = ?`, sessionID).
			Scan(&state, &lostAt)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("task: session %s not found", sessionID)
		}
		if err != nil {
			return err
		}
		if state == "CLOSED" {
			return fmt.Errorf("task: session %s is closed", sessionID)
		}
		if state != "SUSPENDED_OFFLINE" {
			_, err := tx.ExecContext(ctx, `UPDATE sessions SET last_seen_at = ? WHERE session_id = ?`, nowMS, sessionID)
			return err
		}
		res, err := tx.ExecContext(ctx, `
UPDATE sessions SET state = 'ONLINE', last_seen_at = ?, offline_since = 0, lost_at = 0
WHERE session_id = ? AND state = 'SUSPENDED_OFFLINE'`, nowMS, sessionID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return nil
		}
		result.Resumed = true
		result.PreviouslyLost = lostAt > 0
		if !result.PreviouslyLost {
			// Undelivered controls are regenerated from the current task rows;
			// previously delivered frames may still have reached the implant.
			if _, err := tx.ExecContext(ctx, `
DELETE FROM control_outbox WHERE session_id = ? AND sent_at = 0`, sessionID); err != nil {
				return err
			}
			rows, err := tx.QueryContext(ctx, `
SELECT task_id, state, trace_id FROM tasks
WHERE session_id = ? AND state IN (?, ?, ?, ?)
ORDER BY created_at, task_id`, sessionID, StateDispatched, StateRunning, StateProbingTarget, StateCancelRequested)
			if err != nil {
				return err
			}
			type row struct{ taskID, state, traceID string }
			var tasks []row
			for rows.Next() {
				var r row
				if err := rows.Scan(&r.taskID, &r.state, &r.traceID); err != nil {
					rows.Close()
					return err
				}
				tasks = append(tasks, r)
			}
			if err := rows.Err(); err != nil {
				rows.Close()
				return err
			}
			rows.Close()
			for _, r := range tasks {
				switch r.state {
				case StateDispatched, StateRunning:
					res, err := tx.ExecContext(ctx, `
UPDATE tasks SET state = ?, error_detail = ?, version = version + 1, updated_at = ?
WHERE task_id = ? AND state = ?`,
						StateProbingTarget, "session resumed; probing target", nowMS, r.taskID, r.state)
					if err != nil {
						return err
					}
					if n, _ := res.RowsAffected(); n != 1 {
						continue
					}
					if err := appendTransition(ctx, tx, r.taskID, r.state, StateProbingTarget,
						"session.resumed", "SYSTEM", r.traceID, now); err != nil {
						return err
					}
					if err := appendTaskEvent(ctx, tx, r.taskID, sessionID, StateProbingTarget, "", "", r.traceID, now); err != nil {
						return err
					}
					if err := enqueueControlTx(ctx, tx, sessionID, "PROBE_TASK_STATE", r.taskID,
						&pb.ControlMessage{Body: &pb.ControlMessage_ProbeTaskState{
							ProbeTaskState: &pb.ProbeTaskState{TaskId: r.taskID},
						}}, now); err != nil {
						return err
					}
					result.ProbesEnqueued++
				case StateProbingTarget:
					res, err := tx.ExecContext(ctx, `
UPDATE tasks SET version = version + 1, updated_at = ? WHERE task_id = ? AND state = ?`,
						nowMS, r.taskID, StateProbingTarget)
					if err != nil {
						return err
					}
					if n, _ := res.RowsAffected(); n != 1 {
						continue
					}
					if err := enqueueControlTx(ctx, tx, sessionID, "PROBE_TASK_STATE", r.taskID,
						&pb.ControlMessage{Body: &pb.ControlMessage_ProbeTaskState{
							ProbeTaskState: &pb.ProbeTaskState{TaskId: r.taskID},
						}}, now); err != nil {
						return err
					}
					result.ProbesEnqueued++
				case StateCancelRequested:
					res, err := tx.ExecContext(ctx, `
UPDATE tasks SET version = version + 1, updated_at = ? WHERE task_id = ? AND state = ?`,
						nowMS, r.taskID, StateCancelRequested)
					if err != nil {
						return err
					}
					if n, _ := res.RowsAffected(); n != 1 {
						continue
					}
					msg := &pb.ControlMessage{Body: &pb.ControlMessage_CancelTask{
						CancelTask: &pb.CancelTask{TaskId: r.taskID, Reason: "session resumed; cancel redelivered"},
					}}
					if err := enqueueControlTx(ctx, tx, sessionID, "CANCEL_TASK", r.taskID, msg, now); err != nil {
						return err
					}
					result.CancelsEnqueued++
				}
			}
		}
		return appendSessionLifecycleEvent(ctx, tx, "session.resumed", sessionID, map[string]any{
			"session_id": sessionID, "resumed_at": nowMS,
			"previously_lost": result.PreviouslyLost, "probes_enqueued": result.ProbesEnqueued,
			"cancels_enqueued": result.CancelsEnqueued,
		}, now)
	})
	return result, err
}

// ConvergeLostSession atomically marks a long-offline session as lost,
// cancels never-dispatched work, turns in-flight work into an explicit
// uncertain terminal state, and reclaims its lease with a fresh fencing token.
func (e *Engine) ConvergeLostSession(ctx context.Context, sessionID string, now time.Time) (LostSessionResult, error) {
	result := LostSessionResult{SessionID: sessionID}
	nowMS := now.UnixMilli()
	err := e.store.Write(ctx, func(tx *sql.Tx) error {
		var state, parentSessionID string
		var offlineSince, lostAt, lastSeen int64
		err := tx.QueryRowContext(ctx, `
SELECT state, offline_since, lost_at, last_seen_at, parent_session_id
FROM sessions WHERE session_id = ?`, sessionID).
			Scan(&state, &offlineSince, &lostAt, &lastSeen, &parentSessionID)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if state != "SUSPENDED_OFFLINE" || lostAt != 0 {
			return nil
		}
		res, err := tx.ExecContext(ctx, `
UPDATE sessions SET lost_at = ? WHERE session_id = ? AND state = 'SUSPENDED_OFFLINE' AND lost_at = 0`,
			nowMS, sessionID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return nil
		}
		result.Converged = true

		rows, err := tx.QueryContext(ctx, `
SELECT task_id, state, trace_id FROM tasks
WHERE session_id = ? AND state IN (?, ?, ?, ?, ?, ?)
ORDER BY created_at, task_id`, sessionID, StateQueued, StatePendingApproval,
			StateDispatched, StateRunning, StateProbingTarget, StateCancelRequested)
		if err != nil {
			return err
		}
		type row struct{ taskID, state, traceID string }
		var tasks []row
		for rows.Next() {
			var r row
			if err := rows.Scan(&r.taskID, &r.state, &r.traceID); err != nil {
				rows.Close()
				return err
			}
			tasks = append(tasks, r)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
		for _, r := range tasks {
			target := StateUncertainSessionLost
			detail := "session lost before result receipt"
			switch r.state {
			case StateQueued, StatePendingApproval:
				target = StateCancelledLocal
				detail = "session lost before dispatch"
			case StateProbingTarget:
				detail = "session lost before probe reply"
			case StateCancelRequested:
				detail = "session lost before cancel confirmation"
			}
			res, err := tx.ExecContext(ctx, `
UPDATE tasks SET state = ?, error_detail = ?, version = version + 1, updated_at = ?
WHERE task_id = ? AND state = ?`, target, detail, nowMS, r.taskID, r.state)
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n != 1 {
				continue
			}
			if r.state == StatePendingApproval {
				if _, err := tx.ExecContext(ctx, `
UPDATE approvals SET state = ?, decided_by = ?, decided_at = ?, reason = ?
WHERE task_id = ? AND state = 'PENDING'`, approvalCancelled, "SYSTEM", nowMS, detail, r.taskID); err != nil {
					return err
				}
			}
			if err := appendTransition(ctx, tx, r.taskID, r.state, target,
				"session.lost", "SYSTEM", r.traceID, now); err != nil {
				return err
			}
			if err := appendTaskEvent(ctx, tx, r.taskID, sessionID, target, "", "", r.traceID, now); err != nil {
				return err
			}
			if target == StateUncertainSessionLost {
				result.UncertainTasks++
			} else {
				result.CancelledTasks++
			}
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM control_outbox WHERE session_id = ? AND sent_at = 0`, sessionID); err != nil {
			return err
		}
		lease, err := reclaimSessionLeaseTx(ctx, tx, sessionID, now)
		if err != nil {
			return err
		}
		if lease.Reclaimed {
			result.LeaseReclaimed = true
			result.FencingToken = lease.FencingToken
			if err := appendLeaseEventAs(ctx, tx, "lease.reclaimed", sessionID, "SYSTEM", lease.FencingToken,
				map[string]any{
					"old_mode": lease.OldMode, "lock_mode_after": "FREE", "reason": "session.lost",
				}, "SYSTEM", now); err != nil {
				return err
			}
		}
		return appendSessionLifecycleEvent(ctx, tx, "session.lost", sessionID, map[string]any{
			"session_id": sessionID, "lost_at": nowMS, "offline_since": offlineSince,
			"last_seen_at": lastSeen, "parent_session_id": parentSessionID,
			"cancelled_tasks": result.CancelledTasks, "uncertain_tasks": result.UncertainTasks,
			"lease_reclaimed": result.LeaseReclaimed, "fencing_token": result.FencingToken,
		}, now)
	})
	return result, err
}

// ExpireOverdueTasks moves never-dispatched queued or approval-pending work
// past its deadline into EXPIRED_TTL and cancels any still-pending approval.
func (e *Engine) ExpireOverdueTasks(ctx context.Context, now time.Time) (int, error) {
	nowMS := now.UnixMilli()
	expired := 0
	err := e.store.Write(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `
SELECT t.task_id, t.state, t.trace_id, t.session_id
FROM tasks t JOIN sessions s ON s.session_id = t.session_id
WHERE s.state = 'ONLINE' AND t.state IN (?, ?) AND t.deadline_at > 0 AND t.deadline_at <= ?
ORDER BY t.created_at, t.task_id`, StateQueued, StatePendingApproval, nowMS)
		if err != nil {
			return err
		}
		type row struct{ taskID, state, traceID, sessionID string }
		var tasks []row
		for rows.Next() {
			var r row
			if err := rows.Scan(&r.taskID, &r.state, &r.traceID, &r.sessionID); err != nil {
				rows.Close()
				return err
			}
			tasks = append(tasks, r)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
		for _, r := range tasks {
			res, err := tx.ExecContext(ctx, `
UPDATE tasks SET state = ?, error_detail = ?, version = version + 1, updated_at = ?
WHERE task_id = ? AND state = ?`, StateExpiredTTL, "task deadline expired", nowMS, r.taskID, r.state)
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n != 1 {
				continue
			}
			if r.state == StatePendingApproval {
				if _, err := tx.ExecContext(ctx, `
UPDATE approvals SET state = ?, decided_by = ?, decided_at = ?, reason = ?
WHERE task_id = ? AND state = 'PENDING'`, approvalCancelled, "SYSTEM", nowMS, "task deadline expired", r.taskID); err != nil {
					return err
				}
			}
			if err := appendTransition(ctx, tx, r.taskID, r.state, StateExpiredTTL,
				"ttl.expired", "SYSTEM", r.traceID, now); err != nil {
				return err
			}
			if err := appendTaskEvent(ctx, tx, r.taskID, r.sessionID, StateExpiredTTL, "", "", r.traceID, now); err != nil {
				return err
			}
			expired++
		}
		return nil
	})
	return expired, err
}
