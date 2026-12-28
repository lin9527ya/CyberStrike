package server

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cyberstrike/cyberstrike/internal/events"
	"github.com/cyberstrike/cyberstrike/internal/store"
)

func (e *webTestEnv) appendOutbox(t *testing.T, topic string) (int64, string) {
	t.Helper()
	ctx := context.Background()
	var seq int64
	var eventID string
	err := e.app.store.Write(ctx, func(tx *sql.Tx) error {
		var err error
		eventID, err = store.AppendOutbox(ctx, tx, topic, "task", "task-1", "trace-1",
			[]byte(`{"taskId":"task-1"}`), time.Now().UnixMilli())
		if err != nil {
			return err
		}
		return tx.QueryRowContext(ctx, `SELECT seq FROM outbox ORDER BY seq DESC LIMIT 1`).Scan(&seq)
	})
	if err != nil {
		t.Fatalf("append outbox: %v", err)
	}
	return seq, eventID
}

type sseEvent struct {
	id    string
	topic string
}

// sseReader scans an event-stream response body and exposes parsed events.
type sseReader struct {
	events <-chan sseEvent
}

func startSSEReader(resp *http.Response) *sseReader {
	ch := make(chan sseEvent, 16)
	go func() {
		defer close(ch)
		scanner := bufio.NewScanner(resp.Body)
		var id, data string
		for scanner.Scan() {
			line := scanner.Text()
			switch {
			case strings.HasPrefix(line, "id: "):
				id = strings.TrimPrefix(line, "id: ")
			case strings.HasPrefix(line, "data: "):
				data = strings.TrimPrefix(line, "data: ")
			case line == "":
				if data != "" {
					var ev struct {
						Seq   string `json:"seq"`
						Topic string `json:"topic"`
					}
					_ = json.Unmarshal([]byte(data), &ev)
					ch <- sseEvent{id: id, topic: ev.Topic}
				}
				id, data = "", ""
			}
		}
	}()
	return &sseReader{events: ch}
}

func (r *sseReader) next(t *testing.T) sseEvent {
	t.Helper()
	select {
	case ev, ok := <-r.events:
		if !ok {
			t.Fatal("event stream closed before the expected event")
		}
		return ev
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for event-stream message")
		return sseEvent{}
	}
}

func (r *sseReader) expectClosed(t *testing.T) {
	t.Helper()
	select {
	case _, ok := <-r.events:
		if ok {
			t.Fatal("event stream delivered an event after revocation")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("event stream stayed open after revocation")
	}
}

func TestWebEventStreamBackfillLiveAndResume(t *testing.T) {
	env := newWebTestEnv(t)
	srv := httptest.NewServer(env.web.handler())
	defer srv.Close()
	token, _ := env.app.tokens.Issue("web-stream", time.Hour)

	seq1, _ := env.appendOutbox(t, "task.completed")
	seq2, _ := env.appendOutbox(t, "session.online")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/api/web/events/stream?since=0", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("open event stream: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("stream status=%d content-type=%q", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	reader := startSSEReader(resp)

	first := reader.next(t)
	if first.id != strconv.FormatInt(seq1, 10) || first.topic != "task.completed" {
		t.Fatalf("first event = %+v, want seq %d task.completed", first, seq1)
	}
	second := reader.next(t)
	if second.id != strconv.FormatInt(seq2, 10) || second.topic != "session.online" {
		t.Fatalf("second event = %+v, want seq %d session.online", second, seq2)
	}

	// A live bus event (seq already persisted) is forwarded in order.
	seq3, eventID := env.appendOutbox(t, "task.updated")
	env.app.bus.Publish(events.Event{
		Seq: seq3, EventID: eventID, Topic: "task.updated", Payload: []byte(`{}`),
		OccurredAt: time.Now().UnixMilli(),
	})
	live := reader.next(t)
	if live.id != strconv.FormatInt(seq3, 10) || live.topic != "task.updated" {
		t.Fatalf("live event = %+v, want seq %d task.updated", live, seq3)
	}
	cancel()

	// Reconnecting with ?since=<last seen> replays only what was missed.
	resumeReq, err := http.NewRequest(http.MethodGet,
		srv.URL+"/api/web/events/stream?since="+strconv.FormatInt(seq2, 10), nil)
	if err != nil {
		t.Fatal(err)
	}
	resumeReq.Header.Set("Authorization", "Bearer "+token)
	resumeResp, err := http.DefaultClient.Do(resumeReq)
	if err != nil {
		t.Fatalf("resume event stream: %v", err)
	}
	defer resumeResp.Body.Close()
	resume := startSSEReader(resumeResp)
	got := resume.next(t)
	if got.id != strconv.FormatInt(seq3, 10) || got.topic != "task.updated" {
		t.Fatalf("resumed first event = %+v, want seq %d task.updated", got, seq3)
	}
}

func TestWebEventStreamRequiresAuth(t *testing.T) {
	env := newWebTestEnv(t)
	srv := httptest.NewServer(env.web.handler())
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/api/web/events/stream")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated stream status=%d, want 401", resp.StatusCode)
	}
}

func TestWebEventStreamRevocationClosesCertificateStream(t *testing.T) {
	env := newWebTestEnv(t)
	leaf, bundle := env.issueRole(t, "operator", "stream-op")
	_ = leaf

	serverBundle, err := env.mgr.IssueControlServer([]string{"127.0.0.1", "localhost"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	serverCert, err := serverBundle.TLSCertificate()
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(env.web.handler())
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{serverCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    env.mgr.Control.Pool(),
		MinVersion:   tls.VersionTLS12,
		VerifyConnection: func(cs tls.ConnectionState) error {
			return env.app.controlMTLS.VerifyPeer(cs.PeerCertificates)
		},
	}
	srv.StartTLS()
	defer srv.Close()

	clientCert, err := bundle.TLSCertificate()
	if err != nil {
		t.Fatal(err)
	}
	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM(bundle.CAPEM) {
		t.Fatal("failed to load control CA")
	}
	client := &http.Client{Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: caPool, Certificates: []tls.Certificate{clientCert}},
	}}

	env.appendOutbox(t, "task.completed")
	req, err := http.NewRequest(http.MethodGet, srv.URL+"/api/web/events/stream?since=0", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("open mTLS event stream: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("mTLS stream status=%d", resp.StatusCode)
	}
	reader := startSSEReader(resp)
	reader.next(t)

	// Revoking the serial cancels the active stream just like gRPC WatchEvents.
	env.revokeInLedger(t, bundle.SerialHex)
	env.app.controlMTLS.Revoke(bundle.SerialHex)
	reader.expectClosed(t)
}
