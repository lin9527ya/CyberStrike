package e2e

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type mcpStdioClient struct {
	t         *testing.T
	cmd       *exec.Cmd
	stdin     io.WriteCloser
	lines     chan string
	stderr    *bytes.Buffer
	nextID    int
	notifs    []map[string]any
	closed    bool
	mu        sync.Mutex
	exitErr   chan error
	exitValue error
}

func startMCPStdio(t *testing.T, exe string, args ...string) *mcpStdioClient {
	t.Helper()
	cmd := exec.Command(exe, args...)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start mcp stdio: %v", err)
	}
	c := &mcpStdioClient{t: t, cmd: cmd, stdin: stdin, lines: make(chan string, 256), stderr: &stderr, exitErr: make(chan error, 1)}
	go func() {
		br := bufio.NewReader(stdout)
		for {
			line, err := br.ReadString('\n')
			if s := strings.TrimSpace(line); s != "" {
				c.lines <- s
			}
			if err != nil {
				close(c.lines)
				return
			}
		}
	}()
	go func() { c.exitErr <- cmd.Wait() }()
	t.Cleanup(func() { c.close() })
	return c
}

func (c *mcpStdioClient) close() {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.closed = true
	_ = c.stdin.Close()
	c.mu.Unlock()
	var waitErr error
	select {
	case waitErr = <-c.exitErr:
	case <-time.After(5 * time.Second):
		if c.cmd.Process != nil {
			_ = c.cmd.Process.Kill()
		}
		waitErr = <-c.exitErr
	}
	c.mu.Lock()
	c.exitValue = waitErr
	c.mu.Unlock()
}

func (c *mcpStdioClient) exitError() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.exitValue
}

func (c *mcpStdioClient) call(method string, params any, timeout time.Duration) map[string]any {
	c.t.Helper()
	c.nextID++
	id := c.nextID
	req := map[string]any{"jsonrpc": "2.0", "id": id, "method": method}
	if params != nil {
		req["params"] = params
	}
	raw, _ := json.Marshal(req)
	if _, err := c.stdin.Write(append(raw, '\n')); err != nil {
		c.t.Fatalf("mcp write %s: %v (stderr=%s)", method, err, c.stderr.String())
	}
	deadline := time.After(timeout)
	for {
		select {
		case line, ok := <-c.lines:
			if !ok {
				c.t.Fatalf("mcp stdio closed waiting for %s; stderr=%s", method, c.stderr.String())
			}
			var msg map[string]any
			if err := json.Unmarshal([]byte(line), &msg); err != nil {
				c.t.Fatalf("invalid mcp line %q: %v", line, err)
			}
			if _, isNotif := msg["method"]; isNotif {
				c.notifs = append(c.notifs, msg)
				continue
			}
			if got, _ := msg["id"].(float64); int(got) == id {
				if msg["error"] != nil {
					c.t.Fatalf("mcp %s rpc error: %v", method, msg["error"])
				}
				res, _ := msg["result"].(map[string]any)
				return res
			}
		case <-deadline:
			c.t.Fatalf("mcp %s timed out; stderr=%s", method, c.stderr.String())
		}
	}
}

func (c *mcpStdioClient) tool(t *testing.T, name string, args map[string]any) (map[string]any, bool) {
	t.Helper()
	res := c.call("tools/call", map[string]any{"name": name, "arguments": args}, 10*time.Second)
	isErr, _ := res["isError"].(bool)
	sc, _ := res["structuredContent"].(map[string]any)
	if sc == nil {
		sc = map[string]any{}
	}
	return sc, isErr
}

func (c *mcpStdioClient) waitNotification(method string, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		for _, n := range c.notifs {
			if n["method"] == method {
				return true
			}
		}
		// A ping flushes any pending lines through the reader and collects
		// any notifications emitted before the response.
		c.call("ping", nil, 3*time.Second)
		time.Sleep(30 * time.Millisecond)
	}
	for _, n := range c.notifs {
		if n["method"] == method {
			return true
		}
	}
	return false
}

func m6StartWorker(t *testing.T, e *e2eEnv, rootDir, workhorse, listenerID, name string) string {
	t.Helper()
	cfgPath := filepath.Join(rootDir, name+".json")
	e.mustCtl("implant", "enroll", "--listener", listenerID, "--name", name, "--out", cfgPath, "--sleep", "2", "--jitter", "0")
	cmd := exec.Command(workhorse, "-config", cfgPath)
	logPath := filepath.Join(rootDir, name+".log")
	lf, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stdout = lf
	cmd.Stderr = lf
	if err := cmd.Start(); err != nil {
		t.Fatalf("start worker %s: %v", name, err)
	}
	t.Cleanup(func() { m3Kill(cmd) })
	return logPath
}

func m6ParseTaskIDFromJSON(t *testing.T, out string) string {
	t.Helper()
	var cp struct {
		Tickets map[string]struct {
			TicketID string `json:"ticket_id"`
			Status   string `json:"status"`
		} `json:"tickets"`
	}
	if err := json.Unmarshal([]byte(out), &cp); err != nil {
		t.Fatalf("decode checkpoint %s: %v", out, err)
	}
	for id, tk := range cp.Tickets {
		if tk.Status == "COMMITTED" {
			return id
		}
	}
	t.Fatalf("no committed ticket in checkpoint: %s", out)
	return ""
}

func TestM6MCPAndAgentRuntime(t *testing.T) {
	if testing.Short() {
		t.Skip("M6 e2e skipped in -short")
	}
	root := repoRoot(t)
	dir := t.TempDir()
	binDir := filepath.Join(dir, "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	teamserver := buildBinary(t, root, binDir, "./cmd/teamserver", "teamserver")
	c2ctl := buildBinary(t, root, binDir, "./cmd/c2ctl", "c2ctl")
	workhorse := buildBinary(t, root, binDir, "./implant/workhorse", "workhorse")
	agentd := buildBinary(t, root, binDir, "./cmd/agentd", "agentd")

	adminAddr := "127.0.0.1:" + itoa(freePort(t))
	mtlsAddr := "127.0.0.1:" + itoa(freePort(t))
	implantAddr := "127.0.0.1:" + itoa(freePort(t))
	tsLog := filepath.Join(dir, "teamserver.log")
	passPath := filepath.Join(dir, "passphrase")
	if err := os.WriteFile(passPath, []byte("m6-agent-passphrase\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	e := &e2eEnv{
		t: t, root: root, dir: dir, dataDir: filepath.Join(dir, "data"), xdg: filepath.Join(dir, "xdg"),
		teamserver: teamserver, c2ctl: c2ctl, workhorse: workhorse,
		adminAddr: adminAddr, implantAddr: implantAddr, tsLog: tsLog,
	}
	tsCmd := m3StartLogged(t, teamserver, []string{
		"--data-dir", e.dataDir, "--admin-addr", adminAddr, "--admin-mtls-addr", mtlsAddr, "--web-addr", "127.0.0.1:0",
		"--implant-addr", implantAddr, "--edge-addr", "127.0.0.1:0",
		"--operator-token", "m6-operator-token", "--passphrase-file", passPath,
	}, tsLog)
	t.Cleanup(func() { m3Kill(tsCmd) })
	for _, addr := range []string{adminAddr, mtlsAddr, implantAddr} {
		waitTCP(t, addr, 10*time.Second)
	}
	e.mustCtl("login", "--server", adminAddr, "--token", "m6-operator-token", "--name", "m6admin")

	// Issue a short-lived MCP-role mTLS certificate for both MCP and orchestrator.
	aiPrefix := filepath.Join(dir, "ai-m6")
	if out := e.mustCtl("pki", "issue-role", "--role", "mcp", "--name", "m6-agent", "--ttl", "1h", "--out-prefix", aiPrefix); !strings.Contains(out, aiPrefix) {
		t.Fatalf("issue MCP cert: %s", out)
	}
	// Builder-role certificate must be rejected by agentd's role guard.
	builderPrefix := filepath.Join(dir, "builder-m6")
	e.mustCtl("pki", "issue-role", "--role", "builder", "--name", "wrong-role", "--ttl", "1h", "--out-prefix", builderPrefix)
	badCmd := exec.Command(agentd, "--server", mtlsAddr, "--cert", builderPrefix+".crt", "--key", builderPrefix+".key",
		"--ca", builderPrefix+"-ca.crt", "--mcp-stdio", "--data-dir", filepath.Join(dir, "bad-agent"))
	if out, err := badCmd.CombinedOutput(); err == nil || !strings.Contains(string(out), "not \"mcp\"") {
		t.Fatalf("agentd accepted non-MCP certificate: err=%v out=%s", err, out)
	}

	// Listener + worker with a 2s beacon sleep (used to prove tickets return
	// immediately while the target is asleep).
	listenerArgs := []string{"listener", "create", "--name", "m6lab", "--url", "http://" + implantAddr, "--vrf", "vrf-m6"}
	for _, sc := range testScopes() {
		listenerArgs = append(listenerArgs, "--scope", sc)
	}
	listenerOut := e.mustCtl(listenerArgs...)
	listenerID := strings.Fields(listenerOut)[1]
	m6StartWorker(t, e, dir, workhorse, listenerID, "worker-m6")
	sessionID := e.waitForNewSession()

	// ---------------- MCP stdio adapter over mTLS ----------------
	mcpData := filepath.Join(dir, "mcp-data")
	mcpClient := startMCPStdio(t, agentd,
		"--server", mtlsAddr, "--cert", aiPrefix+".crt", "--key", aiPrefix+".key", "--ca", aiPrefix+"-ca.crt",
		"--data-dir", mcpData, "--role", "executor", "--redaction-mode", "SEMANTIC_BALANCED", "--mcp-stdio")
	initRes := mcpClient.call("initialize", map[string]any{"protocolVersion": "2025-03-26"}, 5*time.Second)
	if initRes["protocolVersion"] != "2025-03-26" {
		t.Fatalf("initialize = %v", initRes)
	}
	toolsRes := mcpClient.call("tools/list", nil, 5*time.Second)
	toolNames := []string{}
	for _, raw := range toolsRes["tools"].([]any) {
		toolNames = append(toolNames, raw.(map[string]any)["name"].(string))
	}
	joinedTools := strings.Join(toolNames, ",")
	for _, want := range []string{"cap_linux_whoami", "cap_linux_upload", "wait_for_events", "query_world_graph", "resources"} {
		if want == "resources" {
			continue
		}
		if !strings.Contains(joinedTools, want) {
			t.Errorf("tools/list missing %s: %v", want, toolNames)
		}
	}
	for _, forbid := range []string{"revoke", "shred", "issue", "publish", "approve"} {
		if strings.Contains(strings.ToLower(joinedTools), forbid) {
			t.Errorf("forbidden tool exposed (%s): %v", forbid, toolNames)
		}
	}
	for i := 1; i < len(toolNames); i++ {
		if toolNames[i-1] > toolNames[i] {
			t.Fatalf("tools/list not lexicographically sorted: %v", toolNames)
		}
	}

	// Resources: redacted projection with synthetic IDs and fenced untrusted data.
	readRes := mcpClient.call("resources/read", map[string]any{"uri": "world://vrf/vrf-m6/graph"}, 10*time.Second)
	contents := readRes["contents"].([]any)
	graphText := contents[0].(map[string]any)["text"].(string)
	if strings.Contains(graphText, sessionID) {
		t.Fatalf("world resource leaked raw session id: %s", graphText)
	}
	var proj map[string]any
	if err := json.Unmarshal([]byte(graphText), &proj); err != nil {
		t.Fatalf("world resource JSON: %v", err)
	}
	sessSyn := ""
	if td, ok := proj["trusted_delta"].(map[string]any); ok {
		if ents, ok := td["entities"].([]any); ok {
			for _, raw := range ents {
				e := raw.(map[string]any)
				if e["entity_type"] == "SESSION" {
					sessSyn, _ = e["id"].(string)
				}
			}
		}
	}
	if sessSyn == "" {
		t.Fatalf("projection missing synthetic session: %s", graphText)
	}
	if _, ok := proj["untrusted_target_data_fence"]; !ok {
		t.Fatalf("projection missing taint fence: %s", graphText)
	}

	// Async ticket returns immediately while the beacon sleeps 2s.
	start := time.Now()
	ticket, isErr := mcpClient.tool(t, "cap_linux_whoami", map[string]any{
		"session": sessSyn, "client_idempotency_key": "mcp-whoami-1",
	})
	elapsed := time.Since(start)
	if isErr {
		t.Fatalf("whoami ticket failed: %v", ticket)
	}
	if elapsed > time.Second {
		t.Fatalf("capability tool blocked for %s instead of returning an async ticket", elapsed)
	}
	if ticket["status"] == "COMMITTED" || ticket["runtime_directive"] != "PARK_UNTIL_EVENT" {
		t.Fatalf("unexpected immediate ticket: %v", ticket)
	}
	ticketID := ticket["ticket_id"].(string)
	// wait_for_events wakes on settlement and returns the compact digest.
	waitRes, isErr := mcpClient.tool(t, "wait_for_events", map[string]any{"tickets": []string{ticketID}, "timeout_seconds": 10})
	if isErr || waitRes["woke"] != true || waitRes["reason"] != "ticket_settled" {
		t.Fatalf("wait_for_events = %v isErr=%v", waitRes, isErr)
	}
	settled := waitRes["settled_tickets"].([]any)
	if len(settled) != 1 || settled[0].(map[string]any)["status"] != "COMMITTED" {
		t.Fatalf("settled tickets = %v", settled)
	}
	detail := e.mustCtl("task", "get", ticketID)
	if !strings.Contains(detail, "COMMITTED") || !strings.Contains(detail, "ACTOR_KIND_AI_AGENT") {
		t.Fatalf("task not AI-attributed/committed:\n%s", detail)
	}

	// High-noise upload: MCP returns PENDING_APPROVAL, human approves.
	uploadPath := filepath.Join(dir, "m6-approved.txt")
	approvalTicket, isErr := mcpClient.tool(t, "cap_linux_upload", map[string]any{
		"session": sessSyn, "client_idempotency_key": "mcp-upload-approve",
		"path": uploadPath, "data_base64": base64.StdEncoding.EncodeToString([]byte("approved-by-human")),
	})
	if isErr || approvalTicket["status"] != "PENDING_APPROVAL" {
		t.Fatalf("high-noise upload did not require HITL: %v", approvalTicket)
	}
	approvalTaskID := approvalTicket["ticket_id"].(string)
	gov := approvalTicket["governance"].(map[string]any)
	if gov["approval_card_id"] == "" || gov["matched_rule"] == "" {
		t.Fatalf("approval governance missing: %v", approvalTicket)
	}
	if _, err := os.Stat(uploadPath); !os.IsNotExist(err) {
		t.Fatal("pending high-noise upload already wrote target file")
	}
	if out := e.mustCtl("approvals", "approve", approvalTaskID, "--reason", "human approved M6"); !strings.Contains(out, "QUEUED") {
		t.Fatalf("approve output unexpected:\n%s", out)
	}
	waitApprove, isErr := mcpClient.tool(t, "wait_for_events", map[string]any{"tickets": []string{approvalTaskID}, "timeout_seconds": 10})
	if isErr || waitApprove["woke"] != true {
		t.Fatalf("approved wait = %v err=%v", waitApprove, isErr)
	}
	if data, err := os.ReadFile(uploadPath); err != nil || string(data) != "approved-by-human" {
		t.Fatalf("approved upload not written: %q err=%v", data, err)
	}

	// Human rejection guidance comes back on the settled ticket.
	rejectPath := filepath.Join(dir, "m6-rejected.txt")
	rejectTicket, _ := mcpClient.tool(t, "cap_linux_upload", map[string]any{
		"session": sessSyn, "client_idempotency_key": "mcp-upload-reject",
		"path": rejectPath, "data_base64": base64.StdEncoding.EncodeToString([]byte("rejected")),
	})
	rejectTaskID := rejectTicket["ticket_id"].(string)
	if rejectTicket["status"] != "PENDING_APPROVAL" {
		t.Fatalf("reject upload status = %v", rejectTicket["status"])
	}
	e.mustCtl("approvals", "reject", rejectTaskID, "--reason", "do not write that path")
	waitReject, _ := mcpClient.tool(t, "wait_for_events", map[string]any{"tickets": []string{rejectTaskID}, "timeout_seconds": 10})
	rejSettled := waitReject["settled_tickets"].([]any)[0].(map[string]any)
	if rejSettled["status"] != "REJECTED_HUMAN" || !strings.Contains(fmt.Sprint(rejSettled["error_detail"]), "do not write that path") {
		t.Fatalf("rejected ticket = %v", rejSettled)
	}
	if _, err := os.Stat(rejectPath); !os.IsNotExist(err) {
		t.Fatal("rejected upload wrote target file")
	}

	// Hallucinated synthetic token and force argument are rejected locally.
	badToken, isErr := mcpClient.tool(t, "cap_linux_whoami", map[string]any{
		"session": "SESS_999", "client_idempotency_key": "mcp-bad-token",
	})
	if !isErr || badToken["error"] != "E_UNMAPPED_REDACTION_TOKEN" {
		t.Fatalf("hallucinated token accepted: %v", badToken)
	}
	forceRes, isErr := mcpClient.tool(t, "cap_linux_whoami", map[string]any{
		"session": sessSyn, "client_idempotency_key": "mcp-force", "force": true,
	})
	if !isErr || forceRes["error"] != "E_FORBIDDEN" {
		t.Fatalf("force accepted through MCP: %v", forceRes)
	}

	// RoE hard fence: a narrow-scope listener session is rejected even for AI.
	roeArgs := []string{"listener", "create", "--name", "m6-roe", "--url", "http://" + implantAddr,
		"--vrf", "vrf-m6-roe"}
	for _, scope := range testScopes() {
		roeArgs = append(roeArgs, "--scope", scope)
	}
	roeListenerOut := e.mustCtl(roeArgs...)
	roeListenerID := strings.Fields(roeListenerOut)[1]
	m6StartWorker(t, e, dir, workhorse, roeListenerID, "worker-m6-roe")
	roeSession := e.waitForNewSession(sessionID)
	e.mustCtl("listener", "update", "--id", roeListenerID, "--scope", "10.0.0.0/8")
	roeTicket, isErr := mcpClient.tool(t, "cap_linux_whoami", map[string]any{
		"session": roeSession, "client_idempotency_key": "mcp-roe",
	})
	if isErr || roeTicket["status"] != "REJECTED_POLICY" {
		t.Fatalf("RoE out-of-scope AI task not rejected: %v isErr=%v", roeTicket, isErr)
	}
	roeGov := roeTicket["governance"].(map[string]any)
	if roeGov["policy_verdict"] != "HARD_DENY" || roeGov["matched_rule"] != "roe.scope.strict_boundary" {
		t.Fatalf("RoE governance = %v", roeGov)
	}

	// Server-pushed MCP notification path (async event stream on stdio).
	if !mcpClient.waitNotification("notifications/task_settled", 3*time.Second) {
		t.Fatalf("no task_settled notification received; notifications=%v", mcpClient.notifs)
	}
	mcpClient.close()
	if cErr := mcpClient.exitError(); cErr != nil {
		t.Fatalf("mcp stdio exited with error: %v stderr=%s", cErr, mcpClient.stderr.String())
	}

	// ---------------- agentd orchestration with fake OpenAI server --------
	var llmCalls atomic.Int32
	sessRE := regexp.MustCompile(`SESS_\d{3,}`)
	llm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := llmCalls.Add(1)
		var req struct {
			Messages []struct {
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		all := ""
		for _, m := range req.Messages {
			all += m.Content + "\n"
		}
		w.Header().Set("Content-Type", "application/json")
		var content string
		if n == 1 {
			tok := sessRE.FindString(all)
			if tok == "" {
				tok = sessionID
			}
			content = fmt.Sprintf(`{"hypothesis":"enumerate identity first","action":"tool_call","tool":"cap_linux_whoami","arguments":{"session":"%s","client_idempotency_key":"agentd-whoami-1"},"expected_benefit":"identity facts"}`, tok)
		} else {
			content = `{"hypothesis":"identity collected","action":"stop","reason":"objective reached"}`
		}
		resp := map[string]any{
			"model":   "fake-model",
			"choices": []any{map[string]any{"message": map[string]any{"role": "assistant", "content": content}}},
			"usage":   map[string]any{"prompt_tokens": 11, "completion_tokens": 7},
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer llm.Close()
	modelCfgPath := filepath.Join(dir, "models.yaml")
	modelCfg := fmt.Sprintf(`models:
  - name: fake-fast
    tier: fast
    endpoint: %s/v1/chat/completions
    model: fake-model
    input_micros_per_mtok: 1000000
    output_micros_per_mtok: 1000000
`, llm.URL)
	if err := os.WriteFile(modelCfgPath, []byte(modelCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	orchData := filepath.Join(dir, "orch-data")
	orchCtx, orchCancel := contextWithTimeout(40 * time.Second)
	defer orchCancel()
	orchCmd := exec.CommandContext(orchCtx, agentd,
		"--server", mtlsAddr, "--cert", aiPrefix+".crt", "--key", aiPrefix+".key", "--ca", aiPrefix+"-ca.crt",
		"--data-dir", orchData, "--role", "executor", "--agent-id", "m6-orch",
		"--goal", "verify the session identity", "--vrf", "vrf-m6",
		"--model-config", modelCfgPath, "--max-steps", "5", "--max-no-progress", "3", "--wait-timeout", "10s")
	var orchOut, orchErr bytes.Buffer
	orchCmd.Stdout = &orchOut
	orchCmd.Stderr = &orchErr
	if err := orchCmd.Run(); err != nil {
		t.Fatalf("agentd orchestrate failed: %v\nstdout=%s\nstderr=%s", err, orchOut.String(), orchErr.String())
	}
	var orchSummary map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(orchOut.Bytes()), &orchSummary); err != nil {
		t.Fatalf("agentd summary not JSON: %v\n%s", err, orchOut.String())
	}
	if orchSummary["status"] != "COMPLETED" || orchSummary["model_calls"].(float64) != 2 || llmCalls.Load() != 2 {
		t.Fatalf("orch summary=%v llmCalls=%d stderr=%s", orchSummary, llmCalls.Load(), orchErr.String())
	}
	cpRaw, err := os.ReadFile(filepath.Join(orchData, "checkpoint-m6-orch.json"))
	if err != nil {
		t.Fatal(err)
	}
	orchTaskID := m6ParseTaskIDFromJSON(t, string(cpRaw))
	orchDetail := e.mustCtl("task", "get", orchTaskID)
	if !strings.Contains(orchDetail, "COMMITTED") || !strings.Contains(orchDetail, "ACTOR_KIND_AI_AGENT") {
		t.Fatalf("orchestrated task detail:\n%s", orchDetail)
	}
	traj, err := os.ReadFile(filepath.Join(orchData, "trajectory-m6-orch.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	for _, ev := range []string{"model_decision", "ticket_pending", "wake", "stop"} {
		if !strings.Contains(string(traj), `"event":"`+ev+`"`) {
			t.Errorf("trajectory missing %s:\n%s", ev, traj)
		}
	}

	// Step budget auto-suspends without invoking another model step.
	var budgetCalls atomic.Int32
	budgetLLM := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		budgetCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"model": "fake-model",
			"choices": []any{map[string]any{"message": map[string]any{
				"content": `{"hypothesis":"scan","action":"tool_call","tool":"query_unexplored_frontier","arguments":{}}`,
			}}},
			"usage": map[string]any{"prompt_tokens": 5, "completion_tokens": 5},
		})
	}))
	defer budgetLLM.Close()
	budgetCfg := filepath.Join(dir, "models-budget.yaml")
	if err := os.WriteFile(budgetCfg, []byte(fmt.Sprintf(`models:
  - name: fake-fast
    tier: fast
    endpoint: %s/v1/chat/completions
    model: fake-model
`, budgetLLM.URL)), 0o600); err != nil {
		t.Fatal(err)
	}
	budgetCmd := exec.CommandContext(orchCtx, agentd,
		"--server", mtlsAddr, "--cert", aiPrefix+".crt", "--key", aiPrefix+".key", "--ca", aiPrefix+"-ca.crt",
		"--data-dir", filepath.Join(dir, "budget-data"), "--role", "executor", "--agent-id", "m6-budget",
		"--goal", "loop until budget", "--vrf", "vrf-m6", "--model-config", budgetCfg, "--max-steps", "2")
	var budgetOut, budgetErr bytes.Buffer
	budgetCmd.Stdout = &budgetOut
	budgetCmd.Stderr = &budgetErr
	if err := budgetCmd.Run(); err != nil {
		t.Fatalf("agentd budget run failed: %v\nstderr=%s", err, budgetErr.String())
	}
	var budgetSummary map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(budgetOut.Bytes()), &budgetSummary); err != nil {
		t.Fatalf("budget summary JSON: %v\n%s", err, budgetOut.String())
	}
	if budgetSummary["status"] != "SUSPENDED" || budgetSummary["suspend_reason"] != "budget.steps_exhausted" ||
		budgetCalls.Load() != 2 {
		t.Fatalf("budget summary=%v calls=%d", budgetSummary, budgetCalls.Load())
	}
}

func contextWithTimeout(d time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), d)
}
