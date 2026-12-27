package store

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/cyberstrike/cyberstrike/internal/id"
)

// OutboxRow is one persisted event row.
type OutboxRow struct {
	Seq           int64
	EventID       string
	Topic         string
	AggregateType string
	AggregateID   string
	TraceID       string
	Payload       []byte
	CreatedAt     int64
	PublishedAt   sql.NullInt64
}

// AppendOutbox inserts an event in the same transaction as its state change.
func AppendOutbox(ctx context.Context, tx *sql.Tx, topic, aggregateType, aggregateID, traceID string, payload []byte, createdAt int64) (string, error) {
	eventID := id.New()
	_, err := tx.ExecContext(ctx, `
INSERT INTO outbox (event_id, topic, aggregate_type, aggregate_id, payload, trace_id, created_at)
VALUES (?, ?, ?, ?, ?, ?, ?)`,
		eventID, topic, aggregateType, aggregateID, payload, traceID, createdAt)
	if err != nil {
		return "", fmt.Errorf("store: append outbox %s: %w", topic, err)
	}
	return eventID, nil
}

// ListUnpublishedOutbox returns rows the dispatcher has not delivered yet.
func (s *Store) ListUnpublishedOutbox(ctx context.Context, limit int) ([]OutboxRow, error) {
	if limit <= 0 {
		limit = 64
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT seq, event_id, topic, aggregate_type, aggregate_id, payload, trace_id, created_at, published_at
FROM outbox
WHERE published_at IS NULL
ORDER BY seq
LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("store: list unpublished outbox: %w", err)
	}
	defer rows.Close()
	return scanOutboxRows(rows)
}

// ListOutbox returns events with seq greater than sinceSeq.
func (s *Store) ListOutbox(ctx context.Context, sinceSeq int64, limit int) ([]OutboxRow, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT seq, event_id, topic, aggregate_type, aggregate_id, payload, trace_id, created_at, published_at
FROM outbox
WHERE seq > ?
ORDER BY seq
LIMIT ?`, sinceSeq, limit)
	if err != nil {
		return nil, fmt.Errorf("store: list outbox: %w", err)
	}
	defer rows.Close()
	return scanOutboxRows(rows)
}

func scanOutboxRows(rows *sql.Rows) ([]OutboxRow, error) {
	var out []OutboxRow
	for rows.Next() {
		var r OutboxRow
		if err := rows.Scan(&r.Seq, &r.EventID, &r.Topic, &r.AggregateType, &r.AggregateID,
			&r.Payload, &r.TraceID, &r.CreatedAt, &r.PublishedAt); err != nil {
			return nil, fmt.Errorf("store: scan outbox: %w", err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate outbox: %w", err)
	}
	return out, nil
}

// MarkOutboxPublished marks one row delivered.
func (s *Store) MarkOutboxPublished(ctx context.Context, seq int64, publishedAt int64) error {
	return s.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE outbox SET published_at = ? WHERE seq = ? AND published_at IS NULL`, publishedAt, seq)
		if err != nil {
			return fmt.Errorf("store: mark outbox %d published: %w", seq, err)
		}
		return nil
	})
}

// AppendAudit inserts a causal-ledger entry inside the caller's transaction.
func AppendAudit(ctx context.Context, tx *sql.Tx, traceID, actorKind, actorID, action, targetType, targetID string, detail []byte, createdAt int64) error {
	auditID := id.New()
	_, err := tx.ExecContext(ctx, `
INSERT INTO audit_ledger (audit_id, trace_id, actor_kind, actor_id, action, target_type, target_id, detail_json, created_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		auditID, traceID, actorKind, actorID, action, targetType, targetID, string(detail), createdAt)
	if err != nil {
		return fmt.Errorf("store: append audit %s: %w", action, err)
	}
	return nil
}

// ListOutboxByTrace returns events for one TraceID.
func (s *Store) ListOutboxByTrace(ctx context.Context, traceID string, limit int) ([]OutboxRow, error) {
	if limit <= 0 {
		limit = 200
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT seq, event_id, topic, aggregate_type, aggregate_id, payload, trace_id, created_at, published_at
FROM outbox
WHERE trace_id = ?
ORDER BY seq
LIMIT ?`, traceID, limit)
	if err != nil {
		return nil, fmt.Errorf("store: list outbox by trace: %w", err)
	}
	defer rows.Close()
	return scanOutboxRows(rows)
}
