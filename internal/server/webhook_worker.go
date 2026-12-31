package server

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/cyberstrike/cyberstrike/internal/id"
	"github.com/cyberstrike/cyberstrike/internal/store"
)

const (
	webhookStatePending      = "PENDING"
	webhookStateRetry        = "RETRY"
	webhookStateDelivering   = "DELIVERING"
	webhookStateDelivered    = "DELIVERED"
	webhookStateDead         = "DEAD"
	webhookSignatureHeader   = "X-CyberStrike-Signature"
	webhookTimestampHeader   = "X-CyberStrike-Timestamp"
	webhookDeliveryHeader    = "X-CyberStrike-Delivery"
	webhookEventHeader       = "X-CyberStrike-Event"
	webhookDefaultAttempts   = 5
	webhookDefaultBackoff    = 2 * time.Second
	webhookDefaultMaxBackoff = 5 * time.Minute
	webhookDefaultTimeout    = 5 * time.Second
	webhookDefaultPoll       = time.Second
	webhookDefaultBatch      = 20
	webhookDefaultMaxPayload = 1 << 20
)

type webhookWorkerConfig struct {
	PollInterval    time.Duration
	HTTPTimeout     time.Duration
	MaxAttempts     int
	BaseBackoff     time.Duration
	MaxBackoff      time.Duration
	DeliverBatch    int
	MaxPayloadBytes int
}

func defaultWebhookWorkerConfig() webhookWorkerConfig {
	return webhookWorkerConfig{
		PollInterval: webhookDefaultPoll, HTTPTimeout: webhookDefaultTimeout,
		MaxAttempts: webhookDefaultAttempts, BaseBackoff: webhookDefaultBackoff,
		MaxBackoff: webhookDefaultMaxBackoff, DeliverBatch: webhookDefaultBatch,
		MaxPayloadBytes: webhookDefaultMaxPayload,
	}
}

func (c webhookWorkerConfig) withDefaults() webhookWorkerConfig {
	if c.PollInterval <= 0 {
		c.PollInterval = webhookDefaultPoll
	}
	if c.HTTPTimeout <= 0 {
		c.HTTPTimeout = webhookDefaultTimeout
	}
	if c.MaxAttempts <= 0 {
		c.MaxAttempts = webhookDefaultAttempts
	}
	if c.BaseBackoff <= 0 {
		c.BaseBackoff = webhookDefaultBackoff
	}
	if c.MaxBackoff <= 0 {
		c.MaxBackoff = webhookDefaultMaxBackoff
	}
	if c.DeliverBatch <= 0 {
		c.DeliverBatch = webhookDefaultBatch
	}
	if c.MaxPayloadBytes <= 0 {
		c.MaxPayloadBytes = webhookDefaultMaxPayload
	}
	return c
}

// webhookSubscriptionRow is the internal subscription representation including
// the signing secret (never returned by list RPCs).
type webhookSubscriptionRow struct {
	SubscriptionID string
	Name           string
	URL            string
	Patterns       []string
	Secret         string
	Status         string
	CreatedSeq     int64
	CreatedAt      int64
	UpdatedAt      int64
}

func decodeWebhookSecret(secret string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimSpace(secret))
}

func webhookSignature(secret []byte, timestamp string, body []byte) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(timestamp))
	mac.Write([]byte("."))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

func matchWebhookTopic(patterns []string, topic string) bool {
	for _, raw := range patterns {
		p := strings.TrimSpace(raw)
		switch {
		case p == "*":
			return true
		case strings.HasSuffix(p, ".*"):
			prefix := strings.TrimSuffix(p, "*")
			if strings.HasPrefix(topic, prefix) {
				return true
			}
		case p == topic:
			return true
		}
	}
	return false
}

type webhookDeliveryEnvelope struct {
	DeliveryID       string          `json:"delivery_id"`
	SubscriptionID   string          `json:"subscription_id"`
	EventSeq         int64           `json:"event_seq"`
	Topic            string          `json:"topic"`
	AggregateType    string          `json:"aggregate_type,omitempty"`
	AggregateID      string          `json:"aggregate_id,omitempty"`
	TraceID          string          `json:"trace_id,omitempty"`
	OccurredAt       string          `json:"occurred_at"`
	Payload          json.RawMessage `json:"payload"`
	PayloadTruncated bool            `json:"payload_truncated,omitempty"`
	OriginalBytes    int             `json:"original_bytes,omitempty"`
}

func buildWebhookEnvelope(deliveryID, subscriptionID string, event store.OutboxRow, maxPayload int) []byte {
	payload := event.Payload
	truncated := false
	origBytes := len(payload)
	if len(payload) > maxPayload {
		payload = nil
		truncated = true
	}
	var raw json.RawMessage
	if len(payload) == 0 {
		raw = json.RawMessage(`null`)
	} else if json.Valid(payload) {
		raw = json.RawMessage(append([]byte(nil), payload...))
	} else {
		quoted, _ := json.Marshal(string(payload))
		raw = quoted
	}
	env := webhookDeliveryEnvelope{
		DeliveryID: deliveryID, SubscriptionID: subscriptionID,
		EventSeq: event.Seq, Topic: event.Topic,
		AggregateType: event.AggregateType, AggregateID: event.AggregateID, TraceID: event.TraceID,
		OccurredAt: time.UnixMilli(event.CreatedAt).UTC().Format(time.RFC3339Nano),
		Payload:    raw, PayloadTruncated: truncated, OriginalBytes: origBytes,
	}
	if truncated {
		env.Payload = json.RawMessage(`{"truncated":true}`)
	}
	encoded, _ := json.Marshal(env)
	return encoded
}

func (a *App) loadWebhookSubscriptions(ctx context.Context, activeOnly bool) ([]webhookSubscriptionRow, error) {
	query := `SELECT subscription_id, name, url, event_patterns_json, secret, status, created_seq, created_at, updated_at
FROM webhook_subscriptions`
	if activeOnly {
		query += ` WHERE status = 'ACTIVE'`
	}
	query += ` ORDER BY created_at DESC`
	rows, err := a.store.DB().QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []webhookSubscriptionRow
	for rows.Next() {
		var sub webhookSubscriptionRow
		var patternsJSON string
		if err := rows.Scan(&sub.SubscriptionID, &sub.Name, &sub.URL, &patternsJSON, &sub.Secret,
			&sub.Status, &sub.CreatedSeq, &sub.CreatedAt, &sub.UpdatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(patternsJSON), &sub.Patterns)
		out = append(out, sub)
	}
	return out, rows.Err()
}

func (a *App) loadWebhookSubscription(ctx context.Context, subscriptionID string) (*webhookSubscriptionRow, error) {
	row := a.store.DB().QueryRowContext(ctx, `
SELECT subscription_id, name, url, event_patterns_json, secret, status, created_seq, created_at, updated_at
FROM webhook_subscriptions WHERE subscription_id = ?`, subscriptionID)
	var sub webhookSubscriptionRow
	var patternsJSON string
	if err := row.Scan(&sub.SubscriptionID, &sub.Name, &sub.URL, &patternsJSON, &sub.Secret,
		&sub.Status, &sub.CreatedSeq, &sub.CreatedAt, &sub.UpdatedAt); err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(patternsJSON), &sub.Patterns)
	return &sub, nil
}

type webhookDeliveryRow struct {
	DeliveryID     string
	SubscriptionID string
	EventSeq       int64
	Topic          string
	State          string
	Attempts       int
	NextAttemptAt  int64
	LastStatusCode int
	LastError      string
	PayloadSize    int
	Payload        []byte
	CreatedAt      int64
	UpdatedAt      int64
	DeliveredAt    int64
}

func (a *App) loadDueWebhookDeliveries(ctx context.Context, now int64, limit int) ([]webhookDeliveryRow, error) {
	rows, err := a.store.DB().QueryContext(ctx, `
SELECT delivery_id, subscription_id, event_seq, topic, state, attempts, next_attempt_at,
       last_status_code, last_error, LENGTH(payload_json), payload_json, created_at, updated_at, delivered_at
FROM webhook_deliveries
WHERE state IN ('PENDING', 'RETRY') AND next_attempt_at <= ?
ORDER BY next_attempt_at, delivery_id
LIMIT ?`, now, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []webhookDeliveryRow
	for rows.Next() {
		var d webhookDeliveryRow
		if err := rows.Scan(&d.DeliveryID, &d.SubscriptionID, &d.EventSeq, &d.Topic, &d.State,
			&d.Attempts, &d.NextAttemptAt, &d.LastStatusCode, &d.LastError, &d.PayloadSize,
			&d.Payload, &d.CreatedAt, &d.UpdatedAt, &d.DeliveredAt); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// deliverNewEvents scans the outbox from the worker cursor and snapshots
// matching new events into webhook_deliveries. Events with topics prefixed
// "webhook." are never subscribed to avoid delivery feedback loops.
func (w *webhookWorker) deliverNewEvents(ctx context.Context) error {
	events, err := w.app.store.ListOutbox(ctx, w.cursor, w.cfg.DeliverBatch)
	if err != nil {
		return err
	}
	if len(events) == 0 {
		return nil
	}
	subs, err := w.app.loadWebhookSubscriptions(ctx, true)
	if err != nil {
		return err
	}
	now := time.Now().UTC().UnixMilli()
	if len(subs) > 0 {
		for _, event := range events {
			if strings.HasPrefix(event.Topic, "webhook.") {
				continue
			}
			for _, sub := range subs {
				if event.Seq <= sub.CreatedSeq || !matchWebhookTopic(sub.Patterns, event.Topic) {
					continue
				}
				deliveryID := id.New()
				body := buildWebhookEnvelope(deliveryID, sub.SubscriptionID, event, w.cfg.MaxPayloadBytes)
				err := w.app.store.Write(ctx, func(tx *sql.Tx) error {
					_, ierr := tx.ExecContext(ctx, `
INSERT OR IGNORE INTO webhook_deliveries
  (delivery_id, subscription_id, event_seq, topic, state, attempts, next_attempt_at,
   last_status_code, last_error, payload_json, created_at, updated_at, delivered_at)
VALUES (?, ?, ?, ?, 'PENDING', 0, ?, 0, '', ?, ?, ?, 0)`,
						deliveryID, sub.SubscriptionID, event.Seq, event.Topic, now, body, now, now)
					return ierr
				})
				if err != nil {
					return err
				}
			}
		}
	}
	newCursor := events[len(events)-1].Seq
	if err := w.app.store.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `
INSERT INTO webhook_worker_state (singleton, cursor, updated_at) VALUES (1, ?, ?)
ON CONFLICT(singleton) DO UPDATE SET cursor = excluded.cursor, updated_at = excluded.updated_at`,
			newCursor, now)
		return err
	}); err != nil {
		return err
	}
	w.cursor = newCursor
	return nil
}

func (w *webhookWorker) deliverDue(ctx context.Context) error {
	now := time.Now().UTC()
	due, err := w.app.loadDueWebhookDeliveries(ctx, now.UnixMilli(), w.cfg.DeliverBatch)
	if err != nil {
		return err
	}
	for _, d := range due {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		sub, subErr := w.app.loadWebhookSubscription(ctx, d.SubscriptionID)
		if subErr != nil || sub.Status != "ACTIVE" {
			_ = w.markDeliveryAttempt(ctx, d, false, 0, "subscription missing or inactive", w.cfg.MaxAttempts)
			continue
		}
		// Persist the transient DELIVERING state so a crash mid-request is
		// recovered to RETRY on the next worker start.
		_ = w.app.store.Write(ctx, func(tx *sql.Tx) error {
			_, uerr := tx.ExecContext(ctx, `UPDATE webhook_deliveries SET state = 'DELIVERING', updated_at = ? WHERE delivery_id = ? AND state IN ('PENDING','RETRY')`,
				time.Now().UTC().UnixMilli(), d.DeliveryID)
			return uerr
		})
		statusCode, deliveryErr := sendWebhookHTTP(ctx, w.client, sub.URL, sub.Secret, d.DeliveryID, d.Topic, d.Payload)
		ok := deliveryErr == nil && statusCode >= 200 && statusCode < 300
		errMsg := ""
		if deliveryErr != nil {
			errMsg = deliveryErr.Error()
		} else if !ok {
			errMsg = fmt.Sprintf("HTTP %d", statusCode)
		}
		if err := w.markDeliveryAttempt(ctx, d, ok, statusCode, errMsg, w.cfg.MaxAttempts); err != nil {
			return err
		}
	}
	return nil
}

func (w *webhookWorker) backoff(attempts int) time.Duration {
	if attempts < 1 {
		attempts = 1
	}
	d := w.cfg.BaseBackoff
	for i := 1; i < attempts; i++ {
		d *= 2
		if d >= w.cfg.MaxBackoff {
			return w.cfg.MaxBackoff
		}
	}
	if d > w.cfg.MaxBackoff {
		d = w.cfg.MaxBackoff
	}
	return d
}

// markDeliveryAttempt records one delivery attempt outcome. When attempts
// reach MaxAttempts a failed delivery transitions to DEAD and an audit entry
// is appended (no outbox event is written, avoiding webhook feedback loops).
func (w *webhookWorker) markDeliveryAttempt(ctx context.Context, d webhookDeliveryRow, ok bool, statusCode int, errMsg string, maxAttempts int) error {
	now := time.Now().UTC()
	attempts := d.Attempts + 1
	traceID := id.New()
	state := webhookStateRetry
	nextAttempt := now.Add(w.backoff(attempts)).UnixMilli()
	deliveredAt := int64(0)
	if ok {
		state = webhookStateDelivered
		nextAttempt = now.UnixMilli()
		deliveredAt = now.UnixMilli()
		errMsg = ""
	} else if attempts >= maxAttempts {
		state = webhookStateDead
		nextAttempt = now.UnixMilli()
	}
	if len(errMsg) > 512 {
		errMsg = errMsg[:512]
	}
	err := w.app.store.Write(ctx, func(tx *sql.Tx) error {
		_, uerr := tx.ExecContext(ctx, `
UPDATE webhook_deliveries
SET state = ?, attempts = ?, next_attempt_at = ?, last_status_code = ?, last_error = ?,
    updated_at = ?, delivered_at = ?
WHERE delivery_id = ?`, state, attempts, nextAttempt, statusCode, errMsg, now.UnixMilli(), deliveredAt, d.DeliveryID)
		if uerr != nil {
			return uerr
		}
		if state == webhookStateDead {
			detail, _ := json.Marshal(map[string]any{
				"delivery_id": d.DeliveryID, "subscription_id": d.SubscriptionID,
				"event_seq": d.EventSeq, "topic": d.Topic, "attempts": attempts,
				"last_status_code": statusCode, "last_error": errMsg,
			})
			return store.AppendAudit(ctx, tx, traceID, "SYSTEM", "webhook-worker", "webhook.delivery.dead",
				"webhook_delivery", d.DeliveryID, detail, now.UnixMilli())
		}
		return nil
	})
	return err
}

type webhookWorker struct {
	app    *App
	cfg    webhookWorkerConfig
	client *http.Client
	cursor int64
}

func newWebhookWorker(app *App, cfg webhookWorkerConfig) *webhookWorker {
	cfg = cfg.withDefaults()
	client := &http.Client{
		Timeout: cfg.HTTPTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return &webhookWorker{app: app, cfg: cfg, client: client}
}

func (w *webhookWorker) initCursor(ctx context.Context) error {
	var cursor int64
	err := w.app.store.DB().QueryRowContext(ctx, `SELECT cursor FROM webhook_worker_state WHERE singleton = 1`).Scan(&cursor)
	if errors.Is(err, sql.ErrNoRows) {
		// First start with this database: begin at the current outbox tail so
		// pre-existing history is not delivered to newly created subscriptions.
		if err := w.app.store.DB().QueryRowContext(ctx, `SELECT COALESCE(MAX(seq), 0) FROM outbox`).Scan(&cursor); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	w.cursor = cursor
	now := time.Now().UTC().UnixMilli()
	// Persist the initial cursor and recover deliveries interrupted by a
	// previous shutdown/crash.
	if err := w.app.store.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO webhook_worker_state (singleton, cursor, updated_at) VALUES (1, ?, ?)`, cursor, now); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `UPDATE webhook_deliveries SET state = 'RETRY', next_attempt_at = ?, updated_at = ? WHERE state = 'DELIVERING'`, now, now)
		return err
	}); err != nil {
		return err
	}
	return nil
}

func (w *webhookWorker) tick(ctx context.Context) {
	if err := w.deliverNewEvents(ctx); err != nil && ctx.Err() == nil && w.app.logger != nil {
		w.app.logger.Warn("webhook event scan failed", "err", err)
	}
	if err := w.deliverDue(ctx); err != nil && ctx.Err() == nil && w.app.logger != nil {
		w.app.logger.Warn("webhook delivery tick failed", "err", err)
	}
}

func (w *webhookWorker) run(ctx context.Context) {
	if err := w.initCursor(ctx); err != nil && w.app.logger != nil {
		w.app.logger.Warn("webhook worker init failed", "err", err)
	}
	w.loop(ctx)
}

func (w *webhookWorker) loop(ctx context.Context) {
	w.tick(ctx)
	ticker := time.NewTicker(w.cfg.PollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			w.tick(ctx)
		}
	}
}

func runWebhookWorker(ctx context.Context, app *App, done chan struct{}) {
	runWebhookWorkerWithConfig(ctx, app, defaultWebhookWorkerConfig(), done)
}

func runWebhookWorkerWithConfig(ctx context.Context, app *App, cfg webhookWorkerConfig, done chan struct{}) {
	if done != nil {
		defer close(done)
	}
	newWebhookWorker(app, cfg).run(ctx)
}

func sendWebhookHTTP(ctx context.Context, client *http.Client, url, secret, deliveryID, topic string, body []byte) (int, error) {
	if client == nil {
		client = &http.Client{
			Timeout:       webhookDefaultTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	key, err := decodeWebhookSecret(secret)
	if err != nil || len(key) == 0 {
		return 0, errors.New("webhook: invalid subscription secret")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	timestamp := fmt.Sprintf("%d", time.Now().UTC().Unix())
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "CyberStrike-Webhook/1")
	req.Header.Set(webhookTimestampHeader, timestamp)
	req.Header.Set(webhookSignatureHeader, webhookSignature(key, timestamp, body))
	req.Header.Set(webhookDeliveryHeader, deliveryID)
	req.Header.Set(webhookEventHeader, topic)
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	return resp.StatusCode, nil
}
