package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/roles"
)

var testEventTerminal = pb.Event{Seq: 99, Topic: "task.state_changed", AggregateType: "task", AggregateId: "t-sse",
	PayloadJson: []byte(`{"task_id":"t-sse","state":"COMMITTED","error_code":"OK","capability_id":"linux.whoami"}`)}

func TestHTTPTransportJSONRPCAndSSE(t *testing.T) {
	f := newFakeControl()
	srv, _ := newTestServer(t, f, roles.Executor)
	ts := httptest.NewServer(srv.HTTPHandler())
	defer ts.Close()
	client := ts.Client()

	body := []byte(`{"jsonrpc":"2.0","id":7,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`)
	resp, err := client.Post(ts.URL, "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	result, _ := out["result"].(map[string]any)
	if resp.StatusCode != 200 || result["protocolVersion"] != "2025-03-26" {
		t.Fatalf("initialize http response status=%d body=%v", resp.StatusCode, out)
	}
	// Notification-only POST returns 202 with no body.
	notif := []byte(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	resp2, err := client.Post(ts.URL, "application/json", bytes.NewReader(notif))
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusAccepted {
		t.Fatalf("notification POST status = %d", resp2.StatusCode)
	}
	// Batch request returns an array.
	batch := []byte(`[{"jsonrpc":"2.0","id":1,"method":"ping"},{"jsonrpc":"2.0","id":2,"method":"tools/list"}]`)
	resp3, err := client.Post(ts.URL, "application/json", bytes.NewReader(batch))
	if err != nil {
		t.Fatal(err)
	}
	defer resp3.Body.Close()
	var arr []map[string]any
	if err := json.NewDecoder(resp3.Body).Decode(&arr); err != nil || len(arr) != 2 {
		t.Fatalf("batch response = %v err=%v", arr, err)
	}

	// SSE GET stream receives server notifications.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL, nil)
	sseResp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer sseResp.Body.Close()
	if sseResp.StatusCode != 200 || !strings.HasPrefix(sseResp.Header.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("SSE status=%d content-type=%q", sseResp.StatusCode, sseResp.Header.Get("Content-Type"))
	}
	lines := make(chan string, 16)
	go func() {
		br := bufio.NewReader(sseResp.Body)
		for {
			line, err := br.ReadString('\n')
			if strings.TrimSpace(line) != "" {
				lines <- strings.TrimSpace(line)
			}
			if err != nil {
				close(lines)
				return
			}
		}
	}()
	time.Sleep(30 * time.Millisecond)
	srv.ProcessEvent(&testEventTerminal)
	deadline := time.After(2 * time.Second)
	sawData := false
	for !sawData {
		select {
		case line, ok := <-lines:
			if !ok {
				t.Fatal("SSE stream closed")
			}
			if strings.HasPrefix(line, "data: ") && strings.Contains(line, "notifications/task_settled") {
				sawData = true
			}
		case <-deadline:
			t.Fatal("timed out waiting for SSE notification")
		}
	}
	cancel()
}
