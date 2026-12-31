package server

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/id"
	"github.com/cyberstrike/cyberstrike/internal/store"
)

func validateWebhookURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("url required")
	}
	if len(raw) > 2048 {
		return "", errors.New("url exceeds 2048 characters")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Hostname() == "" {
		return "", errors.New("url must be an absolute http(s) URL with a host")
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
	default:
		return "", errors.New("url scheme must be http or https")
	}
	if u.User != nil {
		return "", errors.New("url must not contain userinfo credentials")
	}
	return raw, nil
}

func normalizeWebhookPatterns(patterns []string) ([]string, error) {
	if len(patterns) == 0 {
		return nil, errors.New("at least one event pattern is required")
	}
	if len(patterns) > 32 {
		return nil, errors.New("at most 32 event patterns are allowed")
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(patterns))
	for _, raw := range patterns {
		p := strings.TrimSpace(raw)
		if p == "" || len(p) > 128 {
			return nil, fmt.Errorf("invalid event pattern %q", raw)
		}
		if p != "*" && !strings.HasSuffix(p, ".*") && strings.Contains(p, "*") {
			return nil, fmt.Errorf("event pattern %q: '*' is only allowed alone or as a trailing '.*'", p)
		}
		if strings.HasSuffix(p, ".*") && len(p) <= 2 {
			return nil, fmt.Errorf("event pattern %q is empty", p)
		}
		for i := 0; i < len(p); i++ {
			c := p[i]
			if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
				c == '.' || c == '_' || c == '-' || c == '*' {
				continue
			}
			return nil, fmt.Errorf("event pattern %q contains unsupported character %q", p, string(c))
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out, nil
}

func webhookSubscriptionToPB(row webhookSubscriptionRow, includeSecret bool) *pb.WebhookSubscription {
	out := &pb.WebhookSubscription{
		SubscriptionId: row.SubscriptionID, Name: row.Name, Url: row.URL,
		EventPatterns: append([]string(nil), row.Patterns...), Status: row.Status,
		CreatedSeq: row.CreatedSeq,
		CreatedAt:  timestamppb.New(time.UnixMilli(row.CreatedAt).UTC()),
		UpdatedAt:  timestamppb.New(time.UnixMilli(row.UpdatedAt).UTC()),
	}
	if includeSecret {
		out.Secret = row.Secret
	}
	return out
}

func webhookDeliveryToPB(d webhookDeliveryRow) *pb.WebhookDelivery {
	out := &pb.WebhookDelivery{
		DeliveryId: d.DeliveryID, SubscriptionId: d.SubscriptionID, EventSeq: uint64(d.EventSeq),
		Topic: d.Topic, State: d.State, Attempts: int32(d.Attempts),
		NextAttemptAt:  timestamppb.New(time.UnixMilli(d.NextAttemptAt).UTC()),
		LastStatusCode: int32(d.LastStatusCode), LastError: d.LastError, PayloadSize: uint32(d.PayloadSize),
		CreatedAt: timestamppb.New(time.UnixMilli(d.CreatedAt).UTC()),
		UpdatedAt: timestamppb.New(time.UnixMilli(d.UpdatedAt).UTC()),
	}
	if d.DeliveredAt > 0 {
		out.DeliveredAt = timestamppb.New(time.UnixMilli(d.DeliveredAt).UTC())
	}
	return out
}

// CreateWebhookSubscription registers an outbox event webhook. The HMAC
// signing secret is generated server-side and returned exactly once.
func (c *ControlServer) CreateWebhookSubscription(ctx context.Context, req *pb.CreateWebhookSubscriptionRequest) (*pb.CreateWebhookSubscriptionResponse, error) {
	operator, err := c.auth(ctx)
	if err != nil {
		return nil, err
	}
	name := strings.TrimSpace(req.GetName())
	if name == "" || len(name) > 128 {
		return nil, status.Error(codes.InvalidArgument, "name must be 1..128 characters")
	}
	webhookURL, err := validateWebhookURL(req.GetUrl())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	patterns, err := normalizeWebhookPatterns(req.GetEventPatterns())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	patternsJSON, _ := json.Marshal(patterns)
	secretBytes := make([]byte, 32)
	if _, err := rand.Read(secretBytes); err != nil {
		return nil, status.Error(codes.Internal, "generate webhook secret failed")
	}
	secret := base64.RawURLEncoding.EncodeToString(secretBytes)
	subscriptionID := id.New()
	traceID := id.New()
	now := c.now()
	var createdSeq int64
	err = c.app.store.Write(ctx, func(tx *sql.Tx) error {
		if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(seq), 0) FROM outbox`).Scan(&createdSeq); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `
INSERT INTO webhook_subscriptions
  (subscription_id, name, url, event_patterns_json, secret, status, created_seq, created_at, updated_at)
VALUES (?, ?, ?, ?, ?, 'ACTIVE', ?, ?, ?)`,
			subscriptionID, name, webhookURL, string(patternsJSON), secret, createdSeq, now.UnixMilli(), now.UnixMilli()); err != nil {
			return err
		}
		detail, _ := json.Marshal(map[string]any{
			"subscription_id": subscriptionID, "name": name, "url": webhookURL,
			"event_patterns": patterns, "created_seq": createdSeq,
		})
		return store.AppendAudit(ctx, tx, traceID, "HUMAN", operator, "webhook.subscription.create", "webhook_subscription", subscriptionID, detail, now.UnixMilli())
	})
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	row := webhookSubscriptionRow{
		SubscriptionID: subscriptionID, Name: name, URL: webhookURL, Patterns: patterns,
		Secret: secret, Status: "ACTIVE", CreatedSeq: createdSeq,
		CreatedAt: now.UnixMilli(), UpdatedAt: now.UnixMilli(),
	}
	return &pb.CreateWebhookSubscriptionResponse{Subscription: webhookSubscriptionToPB(row, true)}, nil
}

// ListWebhookSubscriptions lists active subscriptions without signing secrets.
func (c *ControlServer) ListWebhookSubscriptions(ctx context.Context, _ *pb.ListWebhookSubscriptionsRequest) (*pb.ListWebhookSubscriptionsResponse, error) {
	if _, err := c.auth(ctx); err != nil {
		return nil, err
	}
	rows, err := c.app.loadWebhookSubscriptions(ctx, false)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	resp := &pb.ListWebhookSubscriptionsResponse{}
	for _, row := range rows {
		resp.Subscriptions = append(resp.Subscriptions, webhookSubscriptionToPB(row, false))
	}
	return resp, nil
}

// DeleteWebhookSubscription removes a subscription and its delivery history.
func (c *ControlServer) DeleteWebhookSubscription(ctx context.Context, req *pb.DeleteWebhookSubscriptionRequest) (*pb.DeleteWebhookSubscriptionResponse, error) {
	operator, err := c.auth(ctx)
	if err != nil {
		return nil, err
	}
	subscriptionID := strings.TrimSpace(req.GetSubscriptionId())
	if subscriptionID == "" {
		return nil, status.Error(codes.InvalidArgument, "subscription_id required")
	}
	traceID := id.New()
	now := c.now()
	deleted := false
	err = c.app.store.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM webhook_deliveries WHERE subscription_id = ?`, subscriptionID); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `DELETE FROM webhook_subscriptions WHERE subscription_id = ?`, subscriptionID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n > 0 {
			deleted = true
		}
		if deleted {
			detail, _ := json.Marshal(map[string]any{"subscription_id": subscriptionID})
			return store.AppendAudit(ctx, tx, traceID, "HUMAN", operator, "webhook.subscription.delete", "webhook_subscription", subscriptionID, detail, now.UnixMilli())
		}
		return nil
	})
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	if !deleted {
		return nil, status.Error(codes.NotFound, "webhook subscription not found")
	}
	return &pb.DeleteWebhookSubscriptionResponse{SubscriptionId: subscriptionID, Deleted: true}, nil
}

// ListWebhookDeliveries lists delivery attempts/history (redacted: no stored
// signing secret and only payload size, not the body).
func (c *ControlServer) ListWebhookDeliveries(ctx context.Context, req *pb.ListWebhookDeliveriesRequest) (*pb.ListWebhookDeliveriesResponse, error) {
	if _, err := c.auth(ctx); err != nil {
		return nil, err
	}
	query := `SELECT delivery_id, subscription_id, event_seq, topic, state, attempts, next_attempt_at,
       last_status_code, last_error, LENGTH(payload_json), payload_json, created_at, updated_at, delivered_at
FROM webhook_deliveries WHERE 1 = 1`
	args := []any{}
	if sid := strings.TrimSpace(req.GetSubscriptionId()); sid != "" {
		query += ` AND subscription_id = ?`
		args = append(args, sid)
	}
	if state := strings.ToUpper(strings.TrimSpace(req.GetState())); state != "" {
		switch state {
		case webhookStatePending, webhookStateRetry, webhookStateDelivering, webhookStateDelivered, webhookStateDead:
		default:
			return nil, status.Errorf(codes.InvalidArgument, "invalid delivery state %q", req.GetState())
		}
		query += ` AND state = ?`
		args = append(args, state)
	}
	limit := int(req.GetLimit())
	if limit <= 0 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}
	query += ` ORDER BY created_at DESC, delivery_id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := c.app.store.DB().QueryContext(ctx, query, args...)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	defer rows.Close()
	resp := &pb.ListWebhookDeliveriesResponse{}
	for rows.Next() {
		var d webhookDeliveryRow
		if err := rows.Scan(&d.DeliveryID, &d.SubscriptionID, &d.EventSeq, &d.Topic, &d.State,
			&d.Attempts, &d.NextAttemptAt, &d.LastStatusCode, &d.LastError, &d.PayloadSize,
			&d.Payload, &d.CreatedAt, &d.UpdatedAt, &d.DeliveredAt); err != nil {
			return nil, status.Error(codes.Internal, err.Error())
		}
		resp.Deliveries = append(resp.Deliveries, webhookDeliveryToPB(d))
	}
	if err := rows.Err(); err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	return resp, nil
}

func (c *ControlServer) loadWebhookDelivery(ctx context.Context, deliveryID string) (*webhookDeliveryRow, error) {
	row := c.app.store.DB().QueryRowContext(ctx, `
SELECT delivery_id, subscription_id, event_seq, topic, state, attempts, next_attempt_at,
       last_status_code, last_error, LENGTH(payload_json), payload_json, created_at, updated_at, delivered_at
FROM webhook_deliveries WHERE delivery_id = ?`, deliveryID)
	var d webhookDeliveryRow
	if err := row.Scan(&d.DeliveryID, &d.SubscriptionID, &d.EventSeq, &d.Topic, &d.State,
		&d.Attempts, &d.NextAttemptAt, &d.LastStatusCode, &d.LastError, &d.PayloadSize,
		&d.Payload, &d.CreatedAt, &d.UpdatedAt, &d.DeliveredAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, status.Errorf(codes.NotFound, "webhook delivery %q not found", deliveryID)
		}
		return nil, status.Error(codes.Internal, err.Error())
	}
	return &d, nil
}

// RedeliverWebhookDelivery resets a finished/dead delivery to PENDING with a
// fresh retry budget; the worker picks it up on the next tick.
func (c *ControlServer) RedeliverWebhookDelivery(ctx context.Context, req *pb.RedeliverWebhookDeliveryRequest) (*pb.RedeliverWebhookDeliveryResponse, error) {
	operator, err := c.auth(ctx)
	if err != nil {
		return nil, err
	}
	deliveryID := strings.TrimSpace(req.GetDeliveryId())
	if deliveryID == "" {
		return nil, status.Error(codes.InvalidArgument, "delivery_id required")
	}
	if _, err := c.loadWebhookDelivery(ctx, deliveryID); err != nil {
		return nil, err
	}
	now := c.now()
	traceID := id.New()
	err = c.app.store.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `
UPDATE webhook_deliveries
SET state = 'PENDING', attempts = 0, next_attempt_at = ?, last_status_code = 0,
    last_error = '', delivered_at = 0, updated_at = ?
WHERE delivery_id = ?`, now.UnixMilli(), now.UnixMilli(), deliveryID); err != nil {
			return err
		}
		detail, _ := json.Marshal(map[string]any{"delivery_id": deliveryID})
		return store.AppendAudit(ctx, tx, traceID, "HUMAN", operator, "webhook.delivery.redeliver", "webhook_delivery", deliveryID, detail, now.UnixMilli())
	})
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	updated, err := c.loadWebhookDelivery(ctx, deliveryID)
	if err != nil {
		return nil, err
	}
	return &pb.RedeliverWebhookDeliveryResponse{Delivery: webhookDeliveryToPB(*updated)}, nil
}

// TestWebhookSubscription synchronously sends a signed webhook.test envelope
// to the subscription URL without creating a delivery ledger row.
func (c *ControlServer) TestWebhookSubscription(ctx context.Context, req *pb.TestWebhookSubscriptionRequest) (*pb.TestWebhookSubscriptionResponse, error) {
	operator, err := c.auth(ctx)
	if err != nil {
		return nil, err
	}
	subscriptionID := strings.TrimSpace(req.GetSubscriptionId())
	if subscriptionID == "" {
		return nil, status.Error(codes.InvalidArgument, "subscription_id required")
	}
	sub, err := c.app.loadWebhookSubscription(ctx, subscriptionID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, status.Error(codes.NotFound, "webhook subscription not found")
		}
		return nil, status.Error(codes.Internal, err.Error())
	}
	if sub.Status != "ACTIVE" {
		return nil, status.Error(codes.FailedPrecondition, "webhook subscription is not active")
	}
	now := c.now()
	testDeliveryID := id.New()
	body, _ := json.Marshal(webhookDeliveryEnvelope{
		DeliveryID: testDeliveryID, SubscriptionID: subscriptionID, Topic: "webhook.test",
		OccurredAt: now.Format(time.RFC3339Nano),
		Payload:    json.RawMessage(`{"message":"cyberstrike webhook test"}`),
	})
	started := time.Now()
	client := &http.Client{
		Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	statusCode, sendErr := sendWebhookHTTP(ctx, client, sub.URL, sub.Secret, testDeliveryID, "webhook.test", body)
	duration := time.Since(started)
	resp := &pb.TestWebhookSubscriptionResponse{
		Ok:         sendErr == nil && statusCode >= 200 && statusCode < 300,
		StatusCode: int32(statusCode), DurationMs: duration.Milliseconds(),
	}
	if sendErr != nil {
		resp.Error = sendErr.Error()
	} else if !resp.Ok {
		resp.Error = fmt.Sprintf("HTTP %d", statusCode)
	}
	traceID := id.New()
	detail, _ := json.Marshal(map[string]any{
		"subscription_id": subscriptionID, "ok": resp.Ok, "status_code": statusCode,
		"duration_ms": resp.DurationMs, "error": resp.Error,
	})
	_ = c.app.store.Write(ctx, func(tx *sql.Tx) error {
		return store.AppendAudit(ctx, tx, traceID, "HUMAN", operator, "webhook.subscription.test", "webhook_subscription", subscriptionID, detail, c.now().UnixMilli())
	})
	return resp, nil
}
