//go:build linux

package e2e

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func m10WebBaseURL(t *testing.T, e *e2eEnv) string {
	t.Helper()
	patterns := []*regexp.Regexp{
		regexp.MustCompile(`web_addr=([^\s"]+)`),
		regexp.MustCompile(`"web_addr":"([^"]+)"`),
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		b, _ := os.ReadFile(e.tsLog)
		for _, re := range patterns {
			if m := re.FindSubmatch(b); len(m) == 2 {
				addr := strings.TrimSpace(string(m[1]))
				if !strings.HasPrefix(addr, "http://") && !strings.HasPrefix(addr, "https://") {
					addr = "http://" + addr
				}
				return strings.TrimRight(addr, "/")
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("web_addr not found in teamserver log:\n%s", b)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func m10QueryInt(t *testing.T, e *e2eEnv, query string, args ...any) int {
	t.Helper()
	dsn := "file:" + filepath.Join(e.dataDir, "teamserver.db") + "?mode=ro"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatalf("open teamserver db: %v", err)
	}
	defer db.Close()
	var n int
	if err := db.QueryRow(query, args...).Scan(&n); err != nil {
		t.Fatalf("query %q: %v", query, err)
	}
	return n
}

func m10WaitCount(t *testing.T, e *e2eEnv, want int, timeout time.Duration, query string, args ...any) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var last int
	for {
		last = m10QueryInt(t, e, query, args...)
		if last >= want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("query %q = %d, want >= %d", query, last, want)
		}
		time.Sleep(150 * time.Millisecond)
	}
}

func m10HTTPDo(t *testing.T, client *http.Client, method, url, bearer string, body []byte) (int, []byte) {
	t.Helper()
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, url, reader)
	if err != nil {
		t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, data
}

// TestM10PlatformPlaybookCapsDataPlaneOOB covers the platform additions that
// landed with the WebSocket carrier batch: deterministic Playbook execution via
// the Web API, the v2 read-only capabilities and their world-model projection,
// and the data-plane/OOB lifecycle through the listener's /oob endpoint.
func TestM10PlatformPlaybookCapsDataPlaneOOB(t *testing.T) {
	if testing.Short() {
		t.Skip("M10 platform e2e skipped in -short")
	}
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".ssh", "id_rsa"), []byte("not-a-real-key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(home, ".aws"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".aws", "credentials"), []byte("[default]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	e, sessionID := m9StartEnvWith(t, "m10", nil, []string{"HOME=" + home}, nil)

	base := m10WebBaseURL(t, e)
	client := &http.Client{Timeout: 10 * time.Second}
	code, decoded, raw := webPost(t, client, base, "Login", "", map[string]any{
		"token": "e2e-operator-token", "clientName": "e2e-m10",
	})
	if code != http.StatusOK {
		t.Fatalf("web login status=%d body=%s", code, raw)
	}
	token, _ := decoded["accessToken"].(string)
	if token == "" {
		t.Fatalf("web login missing accessToken: %s", raw)
	}

	// --- Playbook recon-5 via POST /api/web/playbook -----------------------
	code, raw = webRequest(t, client, http.MethodPost, base+"/api/web/playbook", token,
		`{"playbookId":"recon-5","sessionId":"`+sessionID+`"}`)
	if code != http.StatusOK {
		t.Fatalf("POST playbook status=%d body=%s", code, raw)
	}
	var pbResp struct {
		PlaybookID string `json:"playbookId"`
		Run        struct {
			TraceID   string `json:"traceId"`
			Submitted int    `json:"submitted"`
			Failed    int    `json:"failed"`
			Skipped   int    `json:"skipped"`
			Results   []struct {
				NodeID       string `json:"nodeId"`
				CapabilityID string `json:"capabilityId"`
				Status       string `json:"status"`
				TaskID       string `json:"taskId"`
				Error        string `json:"error"`
			} `json:"results"`
		} `json:"run"`
	}
	if err := json.Unmarshal([]byte(raw), &pbResp); err != nil {
		t.Fatalf("decode playbook response %s: %v", raw, err)
	}
	if pbResp.PlaybookID != "recon-5" || pbResp.Run.Submitted != 5 || pbResp.Run.Failed != 0 || pbResp.Run.Skipped != 0 {
		t.Fatalf("playbook run response = %s", raw)
	}
	if len(pbResp.Run.Results) != 5 {
		t.Fatalf("playbook results = %d, want 5: %s", len(pbResp.Run.Results), raw)
	}
	if strings.TrimSpace(pbResp.Run.TraceID) == "" {
		t.Fatalf("playbook traceId is empty: %s", raw)
	}
	for _, step := range pbResp.Run.Results {
		if step.Status != "submitted" || step.TaskID == "" {
			t.Fatalf("playbook step not submitted: %+v (run=%s)", step, raw)
		}
		m4WaitTaskContains(t, e, step.TaskID, "TASK_STATE_COMMITTED", 30*time.Second)
	}
	m10WaitCount(t, e, 5, 5*time.Second, `
SELECT COUNT(1) FROM tasks WHERE trace_id = ? AND state = 'COMMITTED'`, pbResp.Run.TraceID)

	// --- v2 capabilities ----------------------------------------------------
	runCap := func(capabilityID, paramsJSON string) string {
		t.Helper()
		args := []string{"run", sessionID, capabilityID}
		if paramsJSON != "" {
			args = append(args, "--params-json", paramsJSON)
		}
		args = append(args, "--wait", "--timeout", "20s")
		out := e.mustCtl(args...)
		if !strings.Contains(out, "TASK_STATE_COMMITTED") {
			t.Fatalf("%s did not commit:\n%s", capabilityID, out)
		}
		return m4ParseTaskID(t, out)
	}

	// port_check against a real local listener -> CAN_REACH endpoint edge.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()
	target := ln.Addr().String()
	runCap("linux.port_check", `{"target":"`+target+`","timeout_ms":1000}`)
	m10WaitCount(t, e, 1, 10*time.Second, `
SELECT COUNT(1) FROM observations WHERE claim_key = 'task.result.linux.port_check'`)
	m10WaitCount(t, e, 1, 10*time.Second, `
SELECT COUNT(1) FROM entity_anchors WHERE anchor_type = 'endpoint_port' AND anchor_value = ?`, target)
	m10WaitCount(t, e, 1, 10*time.Second, `
SELECT COUNT(1) FROM canonical_edges WHERE edge_type = 'EDGE_TYPE_CAN_REACH'`)

	// cron + cred_enum: observations committed and secret clues projected.
	runCap("linux.cron", "")
	m10WaitCount(t, e, 1, 10*time.Second, `
SELECT COUNT(1) FROM observations WHERE claim_key = 'task.result.linux.cron'`)
	runCap("linux.cred_enum", "")
	m10WaitCount(t, e, 1, 10*time.Second, `
SELECT COUNT(1) FROM observations WHERE claim_key = 'task.result.linux.cred_enum'`)
	m10WaitCount(t, e, 2, 10*time.Second, `
SELECT COUNT(1) FROM entity_anchors WHERE anchor_type = 'secret_ref' AND anchor_value LIKE 'clue:%'`)

	// --- data-plane snapshot + OOB lifecycle --------------------------------
	code, raw = webRequest(t, client, http.MethodGet, base+"/api/web/data-plane", token, "")
	if code != http.StatusOK {
		t.Fatalf("GET data-plane status=%d body=%s", code, raw)
	}
	var dp map[string]json.RawMessage
	if err := json.Unmarshal([]byte(raw), &dp); err != nil {
		t.Fatalf("decode data-plane: %v", err)
	}
	for _, key := range []string{"oobEnabled", "oobOffers", "blobTransfers", "pivotStreams", "pivotQueues"} {
		if _, ok := dp[key]; !ok {
			t.Fatalf("data-plane missing %q: %s", key, raw)
		}
	}

	code, raw = webRequest(t, client, http.MethodPost, base+"/api/web/oob/offers", token,
		`{"chunk_count":2,"ttl_seconds":120}`)
	if code != http.StatusCreated {
		t.Fatalf("POST oob offer status=%d body=%s", code, raw)
	}
	var offerResp struct {
		Offer struct {
			TransferID string `json:"transfer_id"`
			Endpoint   string `json:"endpoint"`
			Token      string `json:"token"`
			ChunkCount int    `json:"chunk_count"`
		} `json:"offer"`
	}
	if err := json.Unmarshal([]byte(raw), &offerResp); err != nil {
		t.Fatalf("decode oob offer: %v", err)
	}
	offer := offerResp.Offer
	if offer.TransferID == "" || offer.Token == "" || offer.ChunkCount != 2 {
		t.Fatalf("offer = %+v", offer)
	}
	if !strings.HasPrefix(offer.Endpoint, "http://"+e.implantAddr+"/oob/") {
		t.Fatalf("offer endpoint = %q, want listener /oob URL", offer.Endpoint)
	}

	// Chunk PUT/GET with bearer token on the listener's OOB endpoint.
	if st, body := m10HTTPDo(t, client, http.MethodPut, offer.Endpoint+"/0", offer.Token, []byte("chunk-zero")); st != http.StatusNoContent {
		t.Fatalf("PUT chunk 0 status=%d body=%s", st, body)
	}
	if st, body := m10HTTPDo(t, client, http.MethodPut, offer.Endpoint+"/1", offer.Token, []byte("chunk-one")); st != http.StatusNoContent {
		t.Fatalf("PUT chunk 1 status=%d body=%s", st, body)
	}
	if st, _ := m10HTTPDo(t, client, http.MethodGet, offer.Endpoint+"/0", "", nil); st != http.StatusForbidden {
		t.Fatalf("GET chunk without token status=%d, want 403", st)
	}
	if st, _ := m10HTTPDo(t, client, http.MethodGet, offer.Endpoint+"/0", "wrong-token", nil); st != http.StatusForbidden {
		t.Fatalf("GET chunk with bad token status=%d, want 403", st)
	}
	if st, body := m10HTTPDo(t, client, http.MethodGet, offer.Endpoint+"/0", offer.Token, nil); st != http.StatusOK || string(body) != "chunk-zero" {
		t.Fatalf("GET chunk 0 status=%d body=%q", st, body)
	}
	if st, body := m10HTTPDo(t, client, http.MethodGet, offer.Endpoint+"/1", offer.Token, nil); st != http.StatusOK || string(body) != "chunk-one" {
		t.Fatalf("GET chunk 1 status=%d body=%q", st, body)
	}

	// Data-plane lists the active offer without leaking its bearer token.
	code, raw = webRequest(t, client, http.MethodGet, base+"/api/web/data-plane", token, "")
	if code != http.StatusOK || !strings.Contains(raw, offer.TransferID) {
		t.Fatalf("data-plane missing active offer %s: status=%d body=%s", offer.TransferID, code, raw)
	}
	if strings.Contains(raw, offer.Token) {
		t.Fatalf("data-plane leaked OOB bearer token: %s", raw)
	}

	// Burn removes the offer and invalidates the OOB endpoint.
	code, raw = webRequest(t, client, http.MethodPost, base+"/api/web/oob/burn", token,
		`{"transfer_id":"`+offer.TransferID+`"}`)
	if code != http.StatusOK {
		t.Fatalf("POST oob burn status=%d body=%s", code, raw)
	}
	if st, _ := m10HTTPDo(t, client, http.MethodGet, offer.Endpoint+"/0", offer.Token, nil); st != http.StatusNotFound {
		t.Fatalf("GET chunk after burn status=%d, want 404", st)
	}
	code, raw = webRequest(t, client, http.MethodGet, base+"/api/web/data-plane", token, "")
	if code != http.StatusOK || strings.Contains(raw, offer.TransferID) {
		t.Fatalf("data-plane still lists burned offer: status=%d body=%s", code, raw)
	}
}
