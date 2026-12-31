package playbook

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

	"github.com/cyberstrike/cyberstrike/internal/id"
	"github.com/cyberstrike/cyberstrike/internal/store"
)

var builtinPlaybookIDs = func() map[string]bool {
	out := map[string]bool{}
	for _, pb := range BuiltinPlaybooks() {
		out[pb.ID] = true
	}
	return out
}()

// IsBuiltin reports whether id names an immutable built-in playbook.
func IsBuiltin(id string) bool { return builtinPlaybookIDs[strings.TrimSpace(id)] }

// ErrBuiltinImmutable is returned when a caller tries to overwrite or delete a
// built-in playbook.
var ErrBuiltinImmutable = errors.New("playbook: built-in playbook is immutable")

// ErrNotFound is returned when a custom playbook or run target is missing.
var ErrNotFound = errors.New("playbook: not found")

// Repository merges the in-process built-in registry with persisted custom
// playbooks and owns the persistent run ledger (audit + outbox + run rows).
type Repository struct {
	st     *store.Store
	mu     sync.RWMutex
	custom map[string]Playbook
}

// NewRepository loads persisted custom playbooks. A nil store yields a
// read-only built-in repository (useful in unit tests).
func NewRepository(st *store.Store) (*Repository, error) {
	r := &Repository{st: st, custom: map[string]Playbook{}}
	if st == nil {
		return r, nil
	}
	rows, err := st.DB().Query(`SELECT definition_json, updated_at FROM playbooks ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("playbook: load custom definitions: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var raw string
		var updatedAt int64
		if err := rows.Scan(&raw, &updatedAt); err != nil {
			return nil, fmt.Errorf("playbook: scan custom definition: %w", err)
		}
		var pb Playbook
		if err := json.Unmarshal([]byte(raw), &pb); err != nil {
			return nil, fmt.Errorf("playbook: decode persisted definition: %w", err)
		}
		pb.Builtin = false
		pb.UpdatedAt = updatedAt
		if IsBuiltin(pb.ID) {
			continue // never shadow an immutable built-in
		}
		if err := Validate(pb); err != nil {
			return nil, fmt.Errorf("playbook: persisted definition %q invalid: %w", pb.ID, err)
		}
		pb = normalizePlaybook(pb)
		r.custom[pb.ID] = clonePlaybook(pb)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("playbook: iterate custom definitions: %w", err)
	}
	return r, nil
}

// List returns built-ins plus custom playbooks sorted by ID.
func (r *Repository) List() []Playbook {
	seen := map[string]bool{}
	out := make([]Playbook, 0, len(builtinPlaybookIDs)+4)
	for _, pb := range List() {
		pb.Builtin = IsBuiltin(pb.ID)
		if pb.Builtin {
			pb.UpdatedAt = 0
		}
		out = append(out, clonePlaybook(pb))
		seen[pb.ID] = true
	}
	if r != nil {
		r.mu.RLock()
		for id, pb := range r.custom {
			if seen[id] {
				continue
			}
			out = append(out, clonePlaybook(pb))
		}
		r.mu.RUnlock()
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Lookup returns one built-in or custom playbook.
func (r *Repository) Lookup(pbID string) (Playbook, bool) {
	pbID = strings.TrimSpace(pbID)
	if r != nil {
		r.mu.RLock()
		if pb, ok := r.custom[pbID]; ok {
			r.mu.RUnlock()
			return clonePlaybook(pb), true
		}
		r.mu.RUnlock()
	}
	if pb, ok := Lookup(pbID); ok {
		pb.Builtin = IsBuiltin(pb.ID)
		return clonePlaybook(pb), true
	}
	return Playbook{}, false
}

// Upsert validates and persists a custom playbook and records audit/outbox
// entries in the same transaction.
func (r *Repository) Upsert(ctx context.Context, pb Playbook, actorKind, actorID, traceID string) (Playbook, error) {
	if r == nil || r.st == nil {
		return Playbook{}, errors.New("playbook: repository has no store")
	}
	pb.ID = strings.TrimSpace(pb.ID)
	pb.Name = strings.TrimSpace(pb.Name)
	pb.Description = strings.TrimSpace(pb.Description)
	pb.Builtin = false
	pb.UpdatedAt = 0
	if IsBuiltin(pb.ID) {
		return Playbook{}, ErrBuiltinImmutable
	}
	if pb.Name == "" {
		pb.Name = pb.ID
	}
	if err := Validate(pb); err != nil {
		return Playbook{}, err
	}
	pb = normalizePlaybook(pb)
	now := time.Now().UTC().UnixMilli()
	pb.UpdatedAt = now
	raw, err := json.Marshal(clonePlaybook(pb))
	if err != nil {
		return Playbook{}, fmt.Errorf("playbook: marshal definition: %w", err)
	}
	actorKind, actorID = normalizeActor(actorKind, actorID)
	if strings.TrimSpace(traceID) == "" {
		traceID = id.New()
	}
	detail, _ := json.Marshal(map[string]any{
		"playbook_id": pb.ID, "name": pb.Name, "error_policy": pb.ErrorPolicy,
		"nodes": len(pb.Nodes), "edges": len(pb.Edges), "max_noise_tier": pb.MaxNoiseTier,
	})
	err = r.st.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `
INSERT INTO playbooks (id, name, description, error_policy, max_noise_tier, definition_json, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(id) DO UPDATE SET
  name = excluded.name, description = excluded.description,
  error_policy = excluded.error_policy, max_noise_tier = excluded.max_noise_tier,
  definition_json = excluded.definition_json, updated_at = excluded.updated_at`,
			pb.ID, pb.Name, pb.Description, pb.ErrorPolicy, pb.MaxNoiseTier, string(raw), now); err != nil {
			return fmt.Errorf("playbook: upsert: %w", err)
		}
		if err := store.AppendAudit(ctx, tx, traceID, actorKind, actorID, "playbook.upsert", "playbook", pb.ID, detail, now); err != nil {
			return err
		}
		if _, err := store.AppendOutbox(ctx, tx, "playbook.upsert", "playbook", pb.ID, traceID, detail, now); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return Playbook{}, err
	}
	r.mu.Lock()
	r.custom[pb.ID] = clonePlaybook(pb)
	r.mu.Unlock()
	return clonePlaybook(pb), nil
}

// Delete removes a custom playbook. Built-ins are immutable.
func (r *Repository) Delete(ctx context.Context, pbID, actorKind, actorID, traceID string) error {
	if r == nil || r.st == nil {
		return errors.New("playbook: repository has no store")
	}
	pbID = strings.TrimSpace(pbID)
	if IsBuiltin(pbID) {
		return ErrBuiltinImmutable
	}
	actorKind, actorID = normalizeActor(actorKind, actorID)
	if strings.TrimSpace(traceID) == "" {
		traceID = id.New()
	}
	now := time.Now().UTC().UnixMilli()
	detail, _ := json.Marshal(map[string]any{"playbook_id": pbID})
	err := r.st.Write(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM playbooks WHERE id = ?`, pbID)
		if err != nil {
			return fmt.Errorf("playbook: delete: %w", err)
		}
		affected, _ := res.RowsAffected()
		if affected == 0 {
			return ErrNotFound
		}
		if err := store.AppendAudit(ctx, tx, traceID, actorKind, actorID, "playbook.delete", "playbook", pbID, detail, now); err != nil {
			return err
		}
		if _, err := store.AppendOutbox(ctx, tx, "playbook.deleted", "playbook", pbID, traceID, detail, now); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return err
	}
	r.mu.Lock()
	delete(r.custom, pbID)
	r.mu.Unlock()
	return nil
}

func normalizeActor(kind, id string) (string, string) {
	kind = strings.TrimSpace(kind)
	if kind == "" {
		kind = "HUMAN"
	}
	id = strings.TrimSpace(id)
	if id == "" {
		id = "operator"
	}
	return kind, id
}

// RecordRun persists one playbook execution together with playbook.run and
// per-step audit/outbox entries, all sharing the run trace id.
func (r *Repository) RecordRun(ctx context.Context, run *RunResult, actorKind, actorID string) error {
	if r == nil || r.st == nil {
		return errors.New("playbook: repository has no store")
	}
	if run == nil {
		return errors.New("playbook: nil run")
	}
	actorKind, actorID = normalizeActor(actorKind, actorID)
	run.ActorKind = actorKind
	run.ActorID = actorID
	if strings.TrimSpace(run.RunID) == "" {
		run.RunID = id.New()
	}
	if run.StartedAt == 0 {
		run.StartedAt = time.Now().UTC().UnixMilli()
	}
	if run.FinishedAt == 0 {
		run.FinishedAt = time.Now().UTC().UnixMilli()
	}
	if run.Order == nil {
		run.Order = []string{}
	}
	if run.Results == nil {
		run.Results = []NodeResult{}
	}
	raw, err := json.Marshal(run)
	if err != nil {
		return fmt.Errorf("playbook: marshal run: %w", err)
	}
	summary, _ := json.Marshal(map[string]any{
		"run_id": run.RunID, "playbook_id": run.PlaybookID, "session_id": run.SessionID,
		"trace_id": run.TraceID, "submitted": run.Submitted, "completed": run.Completed,
		"failed": run.Failed, "skipped": run.Skipped, "order": run.Order,
	})
	now := run.FinishedAt
	err = r.st.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `
INSERT INTO playbook_runs (run_id, playbook_id, session_id, trace_id, actor_kind, actor_id,
                           submitted, failed, skipped, run_json, started_at, finished_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			run.RunID, run.PlaybookID, run.SessionID, run.TraceID, actorKind, actorID,
			run.Submitted, run.Failed, run.Skipped, string(raw), run.StartedAt, run.FinishedAt); err != nil {
			return fmt.Errorf("playbook: insert run: %w", err)
		}
		if err := store.AppendAudit(ctx, tx, run.TraceID, actorKind, actorID, "playbook.run", "playbook", run.PlaybookID, summary, now); err != nil {
			return err
		}
		if _, err := store.AppendOutbox(ctx, tx, "playbook.run", "playbook_run", run.RunID, run.TraceID, raw, now); err != nil {
			return err
		}
		for _, nr := range run.Results {
			stepDetail, _ := json.Marshal(map[string]any{
				"run_id": run.RunID, "playbook_id": run.PlaybookID, "node_id": nr.NodeID,
				"capability_id": nr.CapabilityID, "kind": nr.Kind, "status": nr.Status,
				"task_id": nr.TaskID, "state": nr.State, "error": nr.Error, "warning": nr.Warning,
			})
			action := "playbook.step." + nr.Status
			if err := store.AppendAudit(ctx, tx, run.TraceID, actorKind, actorID, action, "playbook_run", run.RunID, stepDetail, now); err != nil {
				return err
			}
			if _, err := store.AppendOutbox(ctx, tx, action, "playbook_run", run.RunID, run.TraceID, stepDetail, now); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	return nil
}

// ListRuns returns persisted runs newest first, optionally filtered by
// playbook and/or session.
func (r *Repository) ListRuns(ctx context.Context, pbID, sessionID string, limit int) ([]RunResult, error) {
	if r == nil || r.st == nil {
		return nil, errors.New("playbook: repository has no store")
	}
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	query := `SELECT run_json FROM playbook_runs WHERE 1=1`
	args := []any{}
	if s := strings.TrimSpace(pbID); s != "" {
		query += ` AND playbook_id = ?`
		args = append(args, s)
	}
	if s := strings.TrimSpace(sessionID); s != "" {
		query += ` AND session_id = ?`
		args = append(args, s)
	}
	query += ` ORDER BY started_at DESC, run_id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := r.st.DB().QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("playbook: list runs: %w", err)
	}
	defer rows.Close()
	out := make([]RunResult, 0, limit)
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, fmt.Errorf("playbook: scan run: %w", err)
		}
		var run RunResult
		if err := json.Unmarshal([]byte(raw), &run); err != nil {
			return nil, fmt.Errorf("playbook: decode run: %w", err)
		}
		out = append(out, run)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("playbook: iterate runs: %w", err)
	}
	return out, nil
}
