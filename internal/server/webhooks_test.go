package server

import (
	"bytes"
	"context"
	"crypto/hmac"
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc/codes"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/pki"
	"github.com/cyberstrike/cyberstrike/internal/store"
)

type receivedWebhook struct {
	Body      []byte
	Timestamp string
	Signature string
	Delivery  string
	Event     string
	Path      string
}

type webhookReceiver struct {
	mu       sync.Mutex
	received []receivedWebhook
	failLeft int32
	status   int32
	srv      *httptest.Server
}

func newWebhookReceiver(t *testing.T, status int) *webhookReceiver {
	t.Helper()
	r := &webhookReceiver{status: int32(status)}
	r.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		body, _ := io.ReadAll(req.Body)
		r.mu.Lock()
		r.received = append(r.received, receivedWebhook{
			Body: body, Timestamp: req.Header.Get(webhookTimestampHeader),
			Signature: req.Header.Get(webhookSignatureHeader),
			Delivery:  req.Header.Get(webhookDeliveryHeader), Event: req.Header.Get(webhookEventHeader),
			Path: req.URL.Path,
		})
		r.mu.Unlock()
		code := int(atomic.LoadInt32(&r.status))
		if fail := atomic.LoadInt32(&r.failLeft); fail > 0 {
			atomic.AddInt32(&r.failLeft, -1)
			code = http.StatusInternalServerError
		}
		w.WriteHeader(code)
	}))
	t.Cleanup(r.srv.Close)
	return r
}

func (r *webhookReceiver) snapshot() []receivedWebhook {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]receivedWebhook(nil), r.received...)
}

func (r *webhookReceiver) setStatus(status int) {
	atomic.StoreInt32(&r.status, int32(status))
}

func waitForReceived(t *testing.T, r *webhookReceiver, want int, timeout time.Duration) []receivedWebhook {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		got := r.snapshot()
		if len(got) >= want {
			return got
		}
		if time.Now().After(deadline) {
			t.Fatalf("received %d webhook requests, want %d", len(got), want)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func verifyWebhookSignature(t *testing.T, secret string, rec receivedWebhook) {
	t.Helper()
	raw, err := decodeWebhookSecret(secret)
	if err != nil || len(raw) == 0 {
		t.Fatalf("decode secret: %v", err)
	}
	want := webhookSignature(raw, rec.Timestamp, rec.Body)
	if !strings.HasPrefix(rec.Signature, "sha256=") || !hmac.Equal([]byte(rec.Signature), []byte(want)) {
		t.Fatalf("signature mismatch: got %q want %q", rec.Signature, want)
	}
	if rec.Timestamp == "" {
		t.Fatal("missing timestamp header")
	}
}

func appendTestOutbox(t *testing.T, app *App, topic string, payload string) int64 {
	t.Helper()
	ctx := context.Background()
	var seq int64
	if err := app.store.Write(ctx, func(tx *sql.Tx) error {
		if _, err := store.AppendOutbox(ctx, tx, topic, "task", "agg-1", "trace-1", []byte(payload), time.Now().UTC().UnixMilli()); err != nil {
			return err
		}
		return tx.QueryRowContext(ctx, `SELECT MAX(seq) FROM outbox`).Scan(&seq)
	}); err != nil {
		t.Fatalf("append outbox %s: %v", topic, err)
	}
	return seq
}

func waitForDelivery(t *testing.T, app *App, subscriptionID string, eventSeq int64, wantState string, timeout time.Duration) webhookDeliveryRow {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		row := app.store.DB().QueryRow(`
SELECT delivery_id, subscription_id, event_seq, topic, state, attempts, next_attempt_at,
       last_status_code, last_error, LENGTH(payload_json), payload_json, created_at, updated_at, delivered_at
FROM webhook_deliveries WHERE subscription_id = ? AND event_seq = ?`, subscriptionID, eventSeq)
		var d webhookDeliveryRow
		err := row.Scan(&d.DeliveryID, &d.SubscriptionID, &d.EventSeq, &d.Topic, &d.State,
			&d.Attempts, &d.NextAttemptAt, &d.LastStatusCode, &d.LastError, &d.PayloadSize,
			&d.Payload, &d.CreatedAt, &d.UpdatedAt, &d.DeliveredAt)
		if err == nil && d.State == wantState {
			return d
		}
		if time.Now().After(deadline) {
			t.Fatalf("delivery for subscription %s event %d not in state %s (last err=%v)", subscriptionID, eventSeq, wantState, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func startTestWebhookWorker(t *testing.T, app *App, cfg webhookWorkerConfig) func() {
	t.Helper()
	w := newWebhookWorker(app, cfg)
	if err := w.initCursor(context.Background()); err != nil {
		t.Fatalf("webhook worker init: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		w.loop(ctx)
	}()
	var once sync.Once
	stop := func() {
		once.Do(func() {
			cancel()
			<-done
		})
	}
	t.Cleanup(stop)
	return stop
}

func countAuditAction(t *testing.T, app *App, action string) int {
	t.Helper()
	var n int
	if err := app.store.DB().QueryRow(`SELECT COUNT(*) FROM audit_ledger WHERE action = ?`, action).Scan(&n); err != nil {
		t.Fatalf("count audit %s: %v", action, err)
	}
	return n
}

func TestWebhookSubscriptionCRUDValidationAndRBAC(t *testing.T) {
	env := newWebTestEnv(t)
	cs := NewControlServer(env.app)
	ctx := crudAuthContext(t, env)

	badCreates := []*pb.CreateWebhookSubscriptionRequest{
		{Name: "", Url: "https://example.test/hook", EventPatterns: []string{"task.*"}},
		{Name: "bad-scheme", Url: "ftp://example.test/hook", EventPatterns: []string{"task.*"}},
		{Name: "userinfo", Url: "https://user:pass@example.test/hook", EventPatterns: []string{"task.*"}},
		{Name: "no-patterns", Url: "https://example.test/hook"},
		{Name: "bad-pattern", Url: "https://example.test/hook", EventPatterns: []string{"task*"}},
		{Name: "empty-prefix", Url: "https://example.test/hook", EventPatterns: []string{".*"}},
		{Name: "too-many", Url: "https://example.test/hook", EventPatterns: strings.Split(strings.Repeat("task.*,", 33), ",")},
	}
	for _, req := range badCreates {
		_, err := cs.CreateWebhookSubscription(ctx, req)
		mustStatus(t, err, codes.InvalidArgument, "")
	}

	created, err := cs.CreateWebhookSubscription(ctx, &pb.CreateWebhookSubscriptionRequest{
		Name: "tasks", Url: "https://example.test/hook", EventPatterns: []string{"task.*", "task.*", "playbook.run"},
	})
	if err != nil {
		t.Fatalf("create webhook: %v", err)
	}
	sub := created.GetSubscription()
	if sub.GetSubscriptionId() == "" || sub.GetSecret() == "" || sub.GetStatus() != "ACTIVE" || sub.GetUrl() != "https://example.test/hook" {
		t.Fatalf("created subscription = %+v", sub)
	}
	if len(sub.GetEventPatterns()) != 2 || sub.GetEventPatterns()[0] != "task.*" || sub.GetEventPatterns()[1] != "playbook.run" {
		t.Fatalf("patterns = %v, want deduped two", sub.GetEventPatterns())
	}
	if raw, err := decodeWebhookSecret(sub.GetSecret()); err != nil || len(raw) != 32 {
		t.Fatalf("secret decode len=%d err=%v", len(raw), err)
	}

	listed, err := cs.ListWebhookSubscriptions(ctx, &pb.ListWebhookSubscriptionsRequest{})
	if err != nil || len(listed.GetSubscriptions()) != 1 {
		t.Fatalf("list subscriptions = %v err=%v", listed, err)
	}
	if listed.GetSubscriptions()[0].GetSecret() != "" {
		t.Fatal("list must never return signing secret")
	}
	if countAuditAction(t, env.app, "webhook.subscription.create") != 1 {
		t.Fatal("create audit not recorded")
	}

	// Web Connect JSON: admin named account can create, operator named
	// account is denied by operatorDeniedMethods, and the secret appears only
	// in the create response.
	handler := env.web.handler()
	post := func(method, tok, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/cyberstrike.v1.ControlService/"+method, bytes.NewBufferString(body))
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	adminTok, _ := env.app.tokens.IssuePrincipal(tokenPrincipal{Operator: "admin-web", Role: roleAdmin, Projects: []string{"*"}}, time.Hour)
	opTok, _ := env.app.tokens.IssuePrincipal(tokenPrincipal{Operator: "op-web", Role: roleOperator, Projects: []string{"*"}}, time.Hour)
	body := `{"name":"web-admin","url":"https://example.test/web","eventPatterns":["session.*"]}`
	rec := post("CreateWebhookSubscription", adminTok, body)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"secret"`) ||
		!strings.Contains(rec.Body.String(), `"subscriptionId"`) {
		t.Fatalf("web admin create status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = post("CreateWebhookSubscription", opTok, body)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("web operator create status=%d body=%s, want 403", rec.Code, rec.Body.String())
	}
	rec = post("ListWebhookSubscriptions", opTok, `{}`)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), `"secret"`) {
		t.Fatalf("web list status=%d body=%s", rec.Code, rec.Body.String())
	}

	// RBAC matrices for named accounts and mTLS roles.
	if controlAccountMethodAllowed(roleAdmin, "CreateWebhookSubscription") != true ||
		controlAccountMethodAllowed(roleOperator, "CreateWebhookSubscription") != false ||
		controlAccountMethodAllowed(roleAuditor, "CreateWebhookSubscription") != false ||
		controlAccountMethodAllowed(roleOperator, "ListWebhookSubscriptions") != true ||
		controlAccountMethodAllowed(roleAuditor, "ListWebhookDeliveries") != true ||
		controlAccountMethodAllowed(roleAuditor, "RedeliverWebhookDelivery") != false {
		t.Fatal("named account webhook RBAC mismatch")
	}
	if !controlRoleAllowed(pki.RoleOperator, controlServicePrefix+"ListWebhookSubscriptions") ||
		controlRoleAllowed(pki.RoleMCP, controlServicePrefix+"ListWebhookSubscriptions") ||
		controlRoleAllowed(pki.RoleAI, controlServicePrefix+"CreateWebhookSubscription") {
		t.Fatal("mTLS role webhook matrix mismatch")
	}

	// Delete cascades deliveries (none yet) and is idempotent only for the
	// first call.
	del, err := cs.DeleteWebhookSubscription(ctx, &pb.DeleteWebhookSubscriptionRequest{SubscriptionId: sub.GetSubscriptionId()})
	if err != nil || !del.GetDeleted() {
		t.Fatalf("delete subscription resp=%+v err=%v", del, err)
	}
	_, err = cs.DeleteWebhookSubscription(ctx, &pb.DeleteWebhookSubscriptionRequest{SubscriptionId: sub.GetSubscriptionId()})
	mustStatus(t, err, codes.NotFound, "")
	listed, err = cs.ListWebhookSubscriptions(ctx, &pb.ListWebhookSubscriptionsRequest{})
	if err != nil || len(listed.GetSubscriptions()) != 1 || listed.GetSubscriptions()[0].GetName() != "web-admin" {
		t.Fatalf("list after delete = %+v err=%v", listed, err)
	}
	if countAuditAction(t, env.app, "webhook.subscription.delete") != 1 {
		t.Fatal("delete audit not recorded")
	}
	_, err = cs.RedeliverWebhookDelivery(ctx, &pb.RedeliverWebhookDeliveryRequest{DeliveryId: "missing"})
	mustStatus(t, err, codes.NotFound, "")
	_, err = cs.TestWebhookSubscription(ctx, &pb.TestWebhookSubscriptionRequest{SubscriptionId: "missing"})
	mustStatus(t, err, codes.NotFound, "")
}

func TestWebhookWorkerDeliveryFilteringAndSignature(t *testing.T) {
	env := newWebTestEnv(t)
	cs := NewControlServer(env.app)
	ctx := crudAuthContext(t, env)

	oldSeq := appendTestOutbox(t, env.app, "task.state_changed", `{"old":true}`)
	recvA := newWebhookReceiver(t, http.StatusOK)
	recvB := newWebhookReceiver(t, http.StatusOK)
	subA, err := cs.CreateWebhookSubscription(ctx, &pb.CreateWebhookSubscriptionRequest{
		Name: "tasks", Url: recvA.srv.URL + "/hook", EventPatterns: []string{"task.*", "playbook.run"},
	})
	if err != nil {
		t.Fatal(err)
	}
	subB, err := cs.CreateWebhookSubscription(ctx, &pb.CreateWebhookSubscriptionRequest{
		Name: "all", Url: recvB.srv.URL + "/all", EventPatterns: []string{"*"},
	})
	if err != nil {
		t.Fatal(err)
	}
	idA, secretA := subA.GetSubscription().GetSubscriptionId(), subA.GetSubscription().GetSecret()
	idB, secretB := subB.GetSubscription().GetSubscriptionId(), subB.GetSubscription().GetSecret()
	if seq := subA.GetSubscription().GetCreatedSeq(); seq != oldSeq {
		t.Fatalf("created_seq=%d, want old outbox seq %d", seq, oldSeq)
	}

	stop := startTestWebhookWorker(t, env.app, webhookWorkerConfig{
		PollInterval: 15 * time.Millisecond, HTTPTimeout: 2 * time.Second,
		MaxAttempts: 3, BaseBackoff: 20 * time.Millisecond, MaxBackoff: 100 * time.Millisecond,
	})

	// E1: only subB matches (wildcard).
	seq1 := appendTestOutbox(t, env.app, "listener.updated", `{"listener_id":"l-1"}`)
	// E2: both match.
	seq2 := appendTestOutbox(t, env.app, "task.state_changed", `{"task_id":"t-1","state":"COMMITTED"}`)
	// E3: webhook.* topics are always skipped, even for wildcard subscribers.
	appendTestOutbox(t, env.app, "webhook.feedback", `{"ignored":true}`)
	// Old events before subscription creation must not be delivered.
	_ = oldSeq

	recA := waitForReceived(t, recvA, 1, 5*time.Second)
	recB := waitForReceived(t, recvB, 2, 5*time.Second)

	dA := waitForDelivery(t, env.app, idA, seq2, webhookStateDelivered, 5*time.Second)
	dB1 := waitForDelivery(t, env.app, idB, seq1, webhookStateDelivered, 5*time.Second)
	dB2 := waitForDelivery(t, env.app, idB, seq2, webhookStateDelivered, 5*time.Second)
	if dA.Attempts != 1 || dB1.Attempts != 1 || dB2.Attempts != 1 {
		t.Fatalf("attempts = %d/%d/%d, want 1 each", dA.Attempts, dB1.Attempts, dB2.Attempts)
	}

	// Allow several more poll intervals to prove no extra deliveries happen.
	time.Sleep(120 * time.Millisecond)
	if got := len(recvA.snapshot()); got != 1 {
		t.Fatalf("receiver A got %d requests, want 1", got)
	}
	if got := len(recvB.snapshot()); got != 2 {
		t.Fatalf("receiver B got %d requests, want 2", got)
	}
	var totalDeliveries, forbiddenDeliveries int
	if err := env.app.store.DB().QueryRow(`SELECT COUNT(*) FROM webhook_deliveries`).Scan(&totalDeliveries); err != nil {
		t.Fatal(err)
	}
	if err := env.app.store.DB().QueryRow(`SELECT COUNT(*) FROM webhook_deliveries WHERE topic IN ('webhook.feedback','webhook.test') OR event_seq = ?`, oldSeq).Scan(&forbiddenDeliveries); err != nil {
		t.Fatal(err)
	}
	if totalDeliveries != 3 || forbiddenDeliveries != 0 {
		t.Fatalf("deliveries total=%d forbidden=%d, want 3/0", totalDeliveries, forbiddenDeliveries)
	}

	// Verify A's payload, headers, signature and delivery envelope.
	rec := recA[0]
	if rec.Path != "/hook" || rec.Event != "task.state_changed" || rec.Delivery != dA.DeliveryID {
		t.Fatalf("receiver A request = %+v (delivery=%s)", rec, dA.DeliveryID)
	}
	verifyWebhookSignature(t, secretA, rec)
	var envA webhookDeliveryEnvelope
	if err := json.Unmarshal(rec.Body, &envA); err != nil {
		t.Fatalf("decode envelope: %v body=%s", err, rec.Body)
	}
	if envA.DeliveryID != dA.DeliveryID || envA.SubscriptionID != idA || envA.EventSeq != seq2 ||
		envA.Topic != "task.state_changed" || envA.AggregateType != "task" || envA.AggregateID != "agg-1" ||
		envA.TraceID != "trace-1" {
		t.Fatalf("envelope = %+v", envA)
	}
	var payload map[string]any
	if err := json.Unmarshal(envA.Payload, &payload); err != nil || payload["task_id"] != "t-1" || payload["state"] != "COMMITTED" {
		t.Fatalf("payload = %v err=%v", payload, err)
	}

	// B receives E1 then E2, signed with its own secret.
	seenB := map[string]bool{}
	for _, rb := range recB {
		verifyWebhookSignature(t, secretB, rb)
		seenB[rb.Event] = true
	}
	if len(seenB) != 2 || !seenB["listener.updated"] || !seenB["task.state_changed"] || seenB["webhook.feedback"] {
		t.Fatalf("receiver B events = %v", seenB)
	}
	stop()
}

func TestWebhookRetryBackoffAndSuccess(t *testing.T) {
	env := newWebTestEnv(t)
	cs := NewControlServer(env.app)
	ctx := crudAuthContext(t, env)

	recv := newWebhookReceiver(t, http.StatusOK)
	atomic.StoreInt32(&recv.failLeft, 2) // first two attempts fail with 500, third succeeds
	created, err := cs.CreateWebhookSubscription(ctx, &pb.CreateWebhookSubscriptionRequest{
		Name: "retry", Url: recv.srv.URL + "/retry", EventPatterns: []string{"task.*"},
	})
	if err != nil {
		t.Fatal(err)
	}
	subID, secret := created.GetSubscription().GetSubscriptionId(), created.GetSubscription().GetSecret()
	startTestWebhookWorker(t, env.app, webhookWorkerConfig{
		PollInterval: 10 * time.Millisecond, HTTPTimeout: 2 * time.Second,
		MaxAttempts: 5, BaseBackoff: 30 * time.Millisecond, MaxBackoff: 200 * time.Millisecond,
	})
	seq := appendTestOutbox(t, env.app, "task.state_changed", `{"task_id":"retry-1","state":"COMMITTED"}`)

	delivered := waitForDelivery(t, env.app, subID, seq, webhookStateDelivered, 8*time.Second)
	if delivered.Attempts != 3 || delivered.LastStatusCode != http.StatusOK || delivered.LastError != "" {
		t.Fatalf("delivered row = %+v, want attempts=3 status=200", delivered)
	}
	recs := waitForReceived(t, recv, 3, 2*time.Second)
	if len(recs) != 3 {
		t.Fatalf("received %d attempts, want 3", len(recs))
	}
	for i, rec := range recs {
		verifyWebhookSignature(t, secret, rec)
		if rec.Delivery != delivered.DeliveryID || rec.Event != "task.state_changed" {
			t.Fatalf("attempt %d headers delivery=%s event=%s", i, rec.Delivery, rec.Event)
		}
		if !bytes.Equal(rec.Body, recs[0].Body) {
			t.Fatalf("attempt %d body differs from first (retries must reuse the payload snapshot)", i)
		}
	}
	if countAuditAction(t, env.app, "webhook.delivery.dead") != 0 {
		t.Fatal("successful retry must not record dead-letter audit")
	}
	time.Sleep(100 * time.Millisecond)
	if got := len(recv.snapshot()); got != 3 {
		t.Fatalf("receiver got %d requests after delivery, want 3", got)
	}
}

func TestWebhookDeadLetterRedeliverTestPingAndDelete(t *testing.T) {
	env := newWebTestEnv(t)
	cs := NewControlServer(env.app)
	ctx := crudAuthContext(t, env)

	recv := newWebhookReceiver(t, http.StatusInternalServerError)
	created, err := cs.CreateWebhookSubscription(ctx, &pb.CreateWebhookSubscriptionRequest{
		Name: "dlq", Url: recv.srv.URL + "/dlq", EventPatterns: []string{"task.*"},
	})
	if err != nil {
		t.Fatal(err)
	}
	subID, secret := created.GetSubscription().GetSubscriptionId(), created.GetSubscription().GetSecret()
	stop := startTestWebhookWorker(t, env.app, webhookWorkerConfig{
		PollInterval: 10 * time.Millisecond, HTTPTimeout: 2 * time.Second,
		MaxAttempts: 2, BaseBackoff: 10 * time.Millisecond, MaxBackoff: 50 * time.Millisecond,
	})
	seq := appendTestOutbox(t, env.app, "task.state_changed", `{"task_id":"dead-1"}`)
	dead := waitForDelivery(t, env.app, subID, seq, webhookStateDead, 5*time.Second)
	if dead.Attempts != 2 || dead.LastStatusCode != http.StatusInternalServerError ||
		!strings.Contains(dead.LastError, "HTTP 500") || dead.DeliveredAt != 0 {
		t.Fatalf("dead delivery = %+v", dead)
	}
	waitForReceived(t, recv, 2, 2*time.Second)
	if n := countAuditAction(t, env.app, "webhook.delivery.dead"); n != 1 {
		t.Fatalf("dead-letter audit count = %d, want 1", n)
	}

	list, err := cs.ListWebhookDeliveries(ctx, &pb.ListWebhookDeliveriesRequest{SubscriptionId: subID, State: "dead"})
	if err != nil || len(list.GetDeliveries()) != 1 {
		t.Fatalf("list dead deliveries = %+v err=%v", list, err)
	}
	d := list.GetDeliveries()[0]
	if d.GetDeliveryId() != dead.DeliveryID || d.GetEventSeq() != uint64(seq) || d.GetTopic() != "task.state_changed" ||
		d.GetAttempts() != 2 || d.GetLastStatusCode() != 500 || d.GetPayloadSize() == 0 ||
		!strings.Contains(d.GetLastError(), "HTTP 500") || d.GetDeliveredAt() != nil {
		t.Fatalf("delivery pb = %+v", d)
	}
	_, err = cs.ListWebhookDeliveries(ctx, &pb.ListWebhookDeliveriesRequest{State: "BOGUS"})
	mustStatus(t, err, codes.InvalidArgument, "")
	list, err = cs.ListWebhookDeliveries(ctx, &pb.ListWebhookDeliveriesRequest{SubscriptionId: subID, State: "DELIVERED"})
	if err != nil || len(list.GetDeliveries()) != 0 {
		t.Fatalf("filtered deliveries = %+v err=%v", list, err)
	}

	// Manual redelivery resets attempts and succeeds once the receiver recovers.
	recv.setStatus(http.StatusOK)
	redel, err := cs.RedeliverWebhookDelivery(ctx, &pb.RedeliverWebhookDeliveryRequest{DeliveryId: dead.DeliveryID})
	if err != nil {
		t.Fatalf("redeliver: %v", err)
	}
	if redel.GetDelivery().GetState() != webhookStatePending || redel.GetDelivery().GetAttempts() != 0 {
		t.Fatalf("redeliver response = %+v", redel.GetDelivery())
	}
	delivered := waitForDelivery(t, env.app, subID, seq, webhookStateDelivered, 5*time.Second)
	if delivered.Attempts != 1 || delivered.LastStatusCode != http.StatusOK || delivered.DeliveredAt == 0 {
		t.Fatalf("redelivered row = %+v", delivered)
	}
	recs := waitForReceived(t, recv, 3, 2*time.Second)
	verifyWebhookSignature(t, secret, recs[2])
	if recs[2].Delivery != dead.DeliveryID || !bytes.Equal(recs[2].Body, recs[0].Body) {
		t.Fatalf("redelivery request differs from original snapshot: %+v", recs[2])
	}
	if n := countAuditAction(t, env.app, "webhook.delivery.redeliver"); n != 1 {
		t.Fatalf("redeliver audit count = %d, want 1", n)
	}

	// Synchronous signed test ping.
	ping, err := cs.TestWebhookSubscription(ctx, &pb.TestWebhookSubscriptionRequest{SubscriptionId: subID})
	if err != nil {
		t.Fatalf("test webhook: %v", err)
	}
	if !ping.GetOk() || ping.GetStatusCode() != http.StatusOK || ping.GetError() != "" {
		t.Fatalf("test ping response = %+v", ping)
	}
	recs = waitForReceived(t, recv, 4, 2*time.Second)
	pingRec := recs[len(recs)-1]
	if pingRec.Event != "webhook.test" || pingRec.Path != "/dlq" {
		t.Fatalf("ping request = %+v", pingRec)
	}
	verifyWebhookSignature(t, secret, pingRec)
	var pingEnv webhookDeliveryEnvelope
	if err := json.Unmarshal(pingRec.Body, &pingEnv); err != nil || pingEnv.Topic != "webhook.test" || pingEnv.SubscriptionID != subID {
		t.Fatalf("ping envelope = %+v err=%v", pingEnv, err)
	}
	if pingEnv.DeliveryID == "" || pingEnv.DeliveryID != pingRec.Delivery {
		t.Fatalf("ping delivery id mismatch: envelope=%q header=%q", pingEnv.DeliveryID, pingRec.Delivery)
	}
	recv.setStatus(http.StatusServiceUnavailable)
	failedPing, err := cs.TestWebhookSubscription(ctx, &pb.TestWebhookSubscriptionRequest{SubscriptionId: subID})
	if err != nil {
		t.Fatalf("failing test webhook returned RPC error: %v", err)
	}
	if failedPing.GetOk() || failedPing.GetStatusCode() != 503 || !strings.Contains(failedPing.GetError(), "HTTP 503") {
		t.Fatalf("failed ping response = %+v", failedPing)
	}
	if n := countAuditAction(t, env.app, "webhook.subscription.test"); n != 2 {
		t.Fatalf("test ping audit count = %d, want 2", n)
	}

	// Delete removes subscription and its delivery ledger rows.
	stop()
	deleted, err := cs.DeleteWebhookSubscription(ctx, &pb.DeleteWebhookSubscriptionRequest{SubscriptionId: subID})
	if err != nil || !deleted.GetDeleted() {
		t.Fatalf("delete = %+v err=%v", deleted, err)
	}
	var deliveryRows, subRows int
	if err := env.app.store.DB().QueryRow(`SELECT COUNT(*) FROM webhook_deliveries WHERE subscription_id = ?`, subID).Scan(&deliveryRows); err != nil {
		t.Fatal(err)
	}
	if err := env.app.store.DB().QueryRow(`SELECT COUNT(*) FROM webhook_subscriptions WHERE subscription_id = ?`, subID).Scan(&subRows); err != nil {
		t.Fatal(err)
	}
	if deliveryRows != 0 || subRows != 0 {
		t.Fatalf("after delete rows: deliveries=%d subs=%d, want 0/0", deliveryRows, subRows)
	}
	if n := countAuditAction(t, env.app, "webhook.subscription.delete"); n != 1 {
		t.Fatalf("delete audit count = %d, want 1", n)
	}
}

func TestWebhookWorkerCursorPersistsAcrossRestart(t *testing.T) {
	env := newWebTestEnv(t)
	cs := NewControlServer(env.app)
	ctx := crudAuthContext(t, env)
	recv := newWebhookReceiver(t, http.StatusOK)
	created, err := cs.CreateWebhookSubscription(ctx, &pb.CreateWebhookSubscriptionRequest{
		Name: "restart", Url: recv.srv.URL + "/restart", EventPatterns: []string{"task.*"},
	})
	if err != nil {
		t.Fatal(err)
	}
	subID := created.GetSubscription().GetSubscriptionId()
	cfg := webhookWorkerConfig{
		PollInterval: 10 * time.Millisecond, HTTPTimeout: 2 * time.Second,
		MaxAttempts: 3, BaseBackoff: 20 * time.Millisecond, MaxBackoff: 100 * time.Millisecond,
	}
	stop1 := startTestWebhookWorker(t, env.app, cfg)
	seq1 := appendTestOutbox(t, env.app, "task.state_changed", `{"task_id":"restart-1"}`)
	waitForDelivery(t, env.app, subID, seq1, webhookStateDelivered, 5*time.Second)
	waitForReceived(t, recv, 1, 2*time.Second)
	stop1()

	// An event persisted while the worker is down must be picked up from the
	// durable cursor on the next start (not skipped as pre-existing history).
	seq2 := appendTestOutbox(t, env.app, "task.state_changed", `{"task_id":"restart-2"}`)
	startTestWebhookWorker(t, env.app, cfg)
	delivered := waitForDelivery(t, env.app, subID, seq2, webhookStateDelivered, 5*time.Second)
	if delivered.EventSeq != seq2 {
		t.Fatalf("delivered event_seq=%d, want %d", delivered.EventSeq, seq2)
	}
	recs := waitForReceived(t, recv, 2, 2*time.Second)
	if len(recs) != 2 || recs[1].Event != "task.state_changed" {
		t.Fatalf("restart received %d requests, last event=%q", len(recs), recs[len(recs)-1].Event)
	}
	var savedCursor int64
	if err := env.app.store.DB().QueryRow(`SELECT cursor FROM webhook_worker_state WHERE singleton = 1`).Scan(&savedCursor); err != nil {
		t.Fatal(err)
	}
	if savedCursor < seq2 {
		t.Fatalf("persisted cursor=%d, want >= %d", savedCursor, seq2)
	}
	if err := env.app.store.DB().QueryRow(`SELECT COUNT(*) FROM webhook_deliveries WHERE subscription_id = ?`, subID).Scan(&savedCursor); err != nil {
		t.Fatal(err)
	}
	if savedCursor != 2 {
		t.Fatalf("delivery rows=%d, want 2", savedCursor)
	}
}
