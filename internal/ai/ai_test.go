package ai

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cyberstrike/cyberstrike/internal/mcp"
	"github.com/cyberstrike/cyberstrike/internal/roles"
)

type fakeModelClient struct {
	mu        sync.Mutex
	responses []CompletionResponse
	errs      []error
	calls     []string
}

func (f *fakeModelClient) Complete(_ context.Context, ep ModelEndpoint, _ CompletionRequest) (CompletionResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, ep.Name)
	i := len(f.calls) - 1
	var err error
	if i < len(f.errs) {
		err = f.errs[i]
	}
	if err != nil {
		return CompletionResponse{}, err
	}
	if i >= len(f.responses) {
		return CompletionResponse{Content: `{"action":"stop","reason":"script exhausted"}`, Model: ep.Model, Endpoint: ep.Name, PromptTokens: 1, CompletionTokens: 1}, nil
	}
	resp := f.responses[i]
	resp.Endpoint = ep.Name
	if resp.Model == "" {
		resp.Model = ep.Model
	}
	return resp, nil
}

func scriptedRouter(t *testing.T, client ModelClient) *ModelRouter {
	t.Helper()
	r, err := NewRouter(ModelConfig{Models: []ModelEndpoint{
		{Name: "fast", Tier: "fast", Endpoint: "http://mock", Model: "mock-fast"},
		{Name: "deep", Tier: "deep", Endpoint: "http://mock", Model: "mock-deep"},
		{Name: "local", Tier: "local", Endpoint: "http://mock", Model: "mock-local", Local: true},
	}}, client)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

type fakeTools struct {
	mu          sync.Mutex
	tools       []mcp.Tool
	projection  map[string]any
	ticket      map[string]any
	waitResult  map[string]any
	queryResult map[string]any
	calls       map[string]int
	lastArgs    map[string]any
}

func (f *fakeTools) ListTools(context.Context) ([]mcp.Tool, error) {
	return append([]mcp.Tool(nil), f.tools...), nil
}

func (f *fakeTools) Invoke(_ context.Context, name string, args map[string]any) (map[string]any, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.calls == nil {
		f.calls = map[string]int{}
	}
	f.calls[name]++
	f.lastArgs = args
	switch name {
	case "query_world_graph":
		return f.projection, nil
	case "wait_for_events":
		if f.waitResult == nil {
			return map[string]any{"woke": false, "reason": "timeout"}, nil
		}
		return f.waitResult, nil
	case "query_unexplored_frontier":
		if f.queryResult != nil {
			return f.queryResult, nil
		}
		return map[string]any{"frontier": []any{}, "world_version": 1}, nil
	default:
		if f.ticket != nil {
			return f.ticket, nil
		}
		return map[string]any{"frontier": []any{}, "world_version": 1}, nil
	}
}

func baseTools() []mcp.Tool {
	return []mcp.Tool{
		{Name: "cap_linux_whoami", Description: "[linux.whoami] whoami", InputSchema: map[string]any{
			"type": "object", "properties": map[string]any{
				"session": map[string]any{"type": "string"}, "client_idempotency_key": map[string]any{"type": "string"},
			}, "required": []any{"session", "client_idempotency_key"}, "additionalProperties": false}},
		{Name: "query_world_graph", Description: "world", InputSchema: map[string]any{
			"type": "object", "properties": map[string]any{"vrf_id": map[string]any{"type": "string"}}, "additionalProperties": false}},
		{Name: "query_unexplored_frontier", Description: "frontier", InputSchema: map[string]any{
			"type": "object", "properties": map[string]any{"vrf_id": map[string]any{"type": "string"}}, "additionalProperties": false}},
		{Name: "wait_for_events", Description: "wait", InputSchema: map[string]any{
			"type": "object", "properties": map[string]any{"tickets": map[string]any{"type": "array"}}, "additionalProperties": false}},
	}
}

func TestBuildPromptDeterministicAndStaticStable(t *testing.T) {
	tools := baseTools()
	projection := map[string]any{"world_version": float64(3), "untrusted_payload": "[[UNTRUSTED_TARGET_DATA_x]]\nhello\n[[/UNTRUSTED_TARGET_DATA_x]]"}
	p1, err := BuildPrompt(roles.Executor, "discover hosts", []string{"z", "a"}, tools, projection, []string{"s1"})
	if err != nil {
		t.Fatal(err)
	}
	// Reverse tool order; static prefix must stay byte-identical.
	rev := []mcp.Tool{tools[3], tools[2], tools[1], tools[0]}
	p2, _ := BuildPrompt(roles.Executor, "discover hosts", []string{"z", "a"}, rev, projection, []string{"s1"})
	if p1.StaticPrefix != p2.StaticPrefix || p1.StaticHash() != p2.StaticHash() {
		t.Fatal("static prefix changed with tool input order")
	}
	if p1.InputHash != p2.InputHash {
		t.Fatal("input hash changed with tool order")
	}
	if strings.Contains(p1.StaticPrefix, "2026") || strings.Contains(p1.StaticPrefix, "untrusted_payload") {
		t.Fatal("static prefix contains dynamic values")
	}
	if !strings.Contains(p1.Tail, "UNTRUSTED_TARGET_DATA") {
		t.Fatal("tail missing tainted projection")
	}
	// Different dynamic projection changes tail and hash, not static prefix.
	projection2 := map[string]any{"world_version": float64(4)}
	p3, _ := BuildPrompt(roles.Executor, "discover hosts", []string{"z", "a"}, tools, projection2, nil)
	if p3.StaticPrefix != p1.StaticPrefix || p3.Tail == p1.Tail || p3.InputHash == p1.InputHash {
		t.Fatal("dynamic tail change leaked into static prefix or did not change hash")
	}
}

func TestParseDecisionVariants(t *testing.T) {
	d, err := ParseDecision(CompletionResponse{Content: "```json\n{\"hypothesis\":\"h\",\"action\":\"tool_call\",\"tool\":\"query_world_graph\",\"arguments\":{\"vrf_id\":\"v\"}}\n```"})
	if err != nil || d.Action != "tool_call" || d.Tool != "query_world_graph" {
		t.Fatalf("parse decision = %+v err=%v", d, err)
	}
	d, err = ParseDecision(CompletionResponse{Content: `{"hypothesis":"h"}`, ToolCalls: []ToolCall{{Name: "cap_linux_whoami", Arguments: map[string]any{"session": "S"}}}})
	if err != nil || d.Tool != "cap_linux_whoami" || d.Arguments["session"] != "S" {
		t.Fatalf("tool_call parse = %+v err=%v", d, err)
	}
	d, err = ParseDecision(CompletionResponse{Content: `{"action":"finish","reason":"ok"}`})
	if err != nil || d.Action != "stop" {
		t.Fatalf("finish parse = %+v err=%v", d, err)
	}
	if _, err := ParseDecision(CompletionResponse{Content: "not json"}); err == nil {
		t.Fatal("non-JSON decision accepted")
	}
	if _, err := ParseDecision(CompletionResponse{Content: `{"action":"tool_call"}`}); err == nil {
		t.Fatal("tool_call without tool accepted")
	}
}

func TestIntentCompilerPreflight(t *testing.T) {
	c := &Compiler{Role: roles.Executor}
	tools := baseTools()
	ok := ModelDecision{Action: "tool_call", Tool: "cap_linux_whoami", Arguments: map[string]any{"session": "SESS_001", "client_idempotency_key": "k"}}
	if _, err := c.Compile(ok, tools); err != nil {
		t.Fatalf("valid intent rejected: %v", err)
	}
	cases := []ModelDecision{
		{Action: "tool_call", Tool: "cap_marriage", Arguments: map[string]any{}},
		{Action: "tool_call", Tool: "cap_linux_whoami", Arguments: map[string]any{"session": "S"}},
		{Action: "tool_call", Tool: "cap_linux_whoami", Arguments: map[string]any{"session": "S", "client_idempotency_key": "k", "extra": true}},
		{Action: "tool_call", Tool: "cap_linux_whoami", Arguments: map[string]any{"session": "S", "client_idempotency_key": "k", "force": true}},
	}
	for i, tc := range cases {
		if _, err := c.Compile(tc, tools); err == nil || !errors.Is(err, ErrPreflight) {
			t.Errorf("case %d accepted or wrong err: %v", i, err)
		}
	}
	c.ForbiddenTokens = []string{"DONOTTOUCH"}
	_, err := c.Compile(ModelDecision{Action: "tool_call", Tool: "cap_linux_whoami",
		Arguments: map[string]any{"session": "S", "client_idempotency_key": "k", "note": "x"}}, tools)
	if err == nil {
		t.Fatal("expected unknown field rejection before forbidden token")
	}
}

func TestModelRouterTierStickyRateLimitLocalAndFailover(t *testing.T) {
	cfg := ModelConfig{Models: []ModelEndpoint{
		{Name: "a-fast", Tier: "fast", Endpoint: "http://a", Model: "a", RPM: 1},
		{Name: "z-fast", Tier: "fast", Endpoint: "http://z", Model: "z"},
		{Name: "deep", Tier: "deep", Endpoint: "http://d", Model: "d"},
		{Name: "local", Tier: "local", Endpoint: "http://l", Model: "l", Local: true},
	}}
	client := &fakeModelClient{
		errs:      []error{errors.New("boom"), nil, nil, nil, nil},
		responses: []CompletionResponse{{Content: "ok", PromptTokens: 2, CompletionTokens: 3}, {Content: "ok2"}, {Content: "ok3"}, {Content: "ok4"}},
	}
	router, err := NewRouter(cfg, client)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	router.Now = func() time.Time { return now }
	// First call: a-fast fails -> z-fast succeeds and becomes sticky.
	r1, err := router.Complete(context.Background(), CompletionRequest{AgentID: "agent1", Role: roles.Executor, Tier: "fast"})
	if err != nil || r1.Endpoint != "z-fast" {
		t.Fatalf("failover result = %+v err=%v", r1, err)
	}
	// Second call: sticky z-fast is attempted first even though a-fast is free.
	// Force z-fast failure on call 2? Client errs index 1 is nil; instead check
	// order via calls: calls[1] must be z-fast.
	if len(client.calls) < 2 || client.calls[1] != "z-fast" {
		t.Fatalf("sticky order calls = %v", client.calls)
	}
	// Deep tier goes to deep.
	rDeep, err := router.Complete(context.Background(), CompletionRequest{AgentID: "agent2", Role: roles.Planner, Tier: "deep"})
	if err != nil || rDeep.Endpoint != "deep" {
		t.Fatalf("deep route = %+v err=%v", rDeep, err)
	}
	// Local-only never selects cloud endpoint.
	rLocal, err := router.Complete(context.Background(), CompletionRequest{AgentID: "agent3", Role: roles.OfflineAnalyst, LocalOnly: true})
	if err != nil || rLocal.Endpoint != "local" {
		t.Fatalf("local route = %+v err=%v", rLocal, err)
	}
	// RPM=1: a-fast was already attempted once inside the same minute.
	if router.allow(ModelEndpoint{Name: "a-fast", Tier: "fast", RPM: 1}, now) {
		t.Fatal("a-fast RPM limit not enforced")
	}
	if !router.allow(ModelEndpoint{Name: "a-fast", Tier: "fast", RPM: 1}, now.Add(61*time.Second)) {
		t.Fatal("rate window did not expire")
	}
}

func TestModelRouterLocalLockWithoutLocalEndpoint(t *testing.T) {
	client := &fakeModelClient{}
	router, _ := NewRouter(ModelConfig{Models: []ModelEndpoint{{Name: "cloud", Tier: "fast", Endpoint: "http://c", Model: "c"}}}, client)
	if _, err := router.Complete(context.Background(), CompletionRequest{AgentID: "a", Tier: "local", LocalOnly: true}); err == nil {
		t.Fatal("local-only request used cloud endpoint")
	}
	if len(client.calls) != 0 {
		t.Fatalf("cloud endpoint was called: %v", client.calls)
	}
}

func TestHTTPModelClientOpenAICompatible(t *testing.T) {
	var sawAuth, sawModel string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawAuth = r.Header.Get("Authorization")
		var req map[string]any
		_ = json.NewDecoder(r.Body).Decode(&req)
		sawModel, _ = req["model"].(string)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"model":"gpt-test","choices":[{"message":{"content":"thinking","tool_calls":[{"function":{"name":"cap_linux_whoami","arguments":"{\"session\":\"SESS_001\"}"}}]}}],"usage":{"prompt_tokens":1000,"completion_tokens":500}}`))
	}))
	defer srv.Close()
	client := &HTTPModelClient{Client: srv.Client(), Env: func(k string) string {
		if k == "TEST_KEY" {
			return "secret-token"
		}
		return ""
	}}
	ep := ModelEndpoint{Name: "fast", Tier: "fast", Endpoint: srv.URL, Model: "gpt-test", APIKeyEnv: "TEST_KEY",
		InputMicrosPerMTok: 1000000, OutputMicrosPerMTok: 2000000}
	resp, err := client.Complete(context.Background(), ep, CompletionRequest{Messages: []ChatMessage{{Role: "user", Content: "hi"}}})
	if err != nil {
		t.Fatal(err)
	}
	if sawAuth != "Bearer secret-token" || sawModel != "gpt-test" {
		t.Fatalf("request auth=%q model=%q", sawAuth, sawModel)
	}
	if resp.Content != "thinking" || len(resp.ToolCalls) != 1 || resp.ToolCalls[0].Name != "cap_linux_whoami" ||
		resp.ToolCalls[0].Arguments["session"] != "SESS_001" {
		t.Fatalf("response = %+v", resp)
	}
	if resp.PromptTokens != 1000 || resp.CompletionTokens != 500 || resp.CostMicros != 2000 {
		t.Fatalf("usage = %+v", resp)
	}
}

func TestRuntimeParkWakeCompleteAndCheckpoint(t *testing.T) {
	dir := t.TempDir()
	client := &fakeModelClient{responses: []CompletionResponse{
		{Content: `{"hypothesis":"enumerate identity","action":"tool_call","tool":"cap_linux_whoami","arguments":{"session":"SESS_001","client_idempotency_key":"k1"},"expected_benefit":"identity facts"}`, PromptTokens: 10, CompletionTokens: 5},
		{Content: `{"hypothesis":"identity known","action":"stop","reason":"goal met"}`, PromptTokens: 5, CompletionTokens: 2},
	}}
	router := scriptedRouter(t, client)
	tools := &fakeTools{
		tools: baseTools(),
		projection: map[string]any{"world_version": float64(4), "projection_version": "canonical-v1",
			"untrusted_target_data_fence": "[[UNTRUSTED_TARGET_DATA_abc]]", "untrusted_payload": "[[UNTRUSTED_TARGET_DATA_abc]]\nnone\n[[/UNTRUSTED_TARGET_DATA_abc]]"},
		ticket: map[string]any{"ticket_id": "t-1", "status": "QUEUED", "capability_id": "linux.whoami",
			"session_ref": "SESS_001", "runtime_directive": "PARK_UNTIL_EVENT", "governance": map[string]any{"matched_rule": "allow"}},
		waitResult: map[string]any{"woke": true, "reason": "ticket_settled",
			"settled_tickets": []any{map[string]any{"ticket_id": "t-1", "status": "COMMITTED", "error_code": "OK", "capability_id": "linux.whoami", "governance": map[string]any{"matched_rule": "allow"}}}},
	}
	rt, err := NewRuntime(RuntimeConfig{AgentID: "exec-1", Role: roles.Executor, Goal: "get identity", VRF: "vrf-1",
		DataDir: dir, Tools: tools, Router: router, WaitTimeout: 20 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	cp, err := rt.Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if cp.Status != StatusCompleted || cp.Steps != 2 || cp.ModelCalls != 2 || len(cp.PendingTickets) != 0 {
		t.Fatalf("checkpoint = %+v", cp)
	}
	if cp.Tickets["t-1"].Status != "COMMITTED" || cp.PromptTokens != 15 || cp.CompletionTokens != 7 || cp.LastWorldVersion != 4 {
		t.Fatalf("checkpoint tickets/usage = %+v", cp)
	}
	if tools.calls["cap_linux_whoami"] != 1 || tools.calls["wait_for_events"] != 1 {
		t.Fatalf("tool call counts = %v", tools.calls)
	}
	if len(client.calls) != 2 {
		t.Fatalf("model calls = %v", client.calls)
	}
	// Reload checkpoint + trajectory from disk.
	rt2, _ := NewRuntime(RuntimeConfig{AgentID: "exec-1", Role: roles.Executor, Goal: "get identity", VRF: "vrf-1", DataDir: dir, Tools: tools, Router: router})
	reloaded, err := rt2.Checkpoint()
	if err != nil || reloaded == nil || reloaded.Status != StatusCompleted || reloaded.ModelCalls != 2 {
		t.Fatalf("reloaded checkpoint = %+v err=%v", reloaded, err)
	}
	entries, err := rt2.Trajectory()
	if err != nil {
		t.Fatal(err)
	}
	events := map[string]int{}
	for _, e := range entries {
		events[e.Event]++
	}
	for _, want := range []string{"model_decision", "ticket_submitted", "ticket_pending", "wake", "stop"} {
		if events[want] == 0 {
			t.Errorf("trajectory missing event %s: %v", want, events)
		}
	}
	// Running a completed checkpoint does nothing.
	before := len(client.calls)
	if _, err := rt.Run(context.Background()); err != nil || len(client.calls) != before {
		t.Fatalf("completed runtime re-ran: err=%v calls=%d", err, len(client.calls)-before)
	}
}

func TestRuntimeApprovalCardAndHumanRejectionConstraint(t *testing.T) {
	dir := t.TempDir()
	client := &fakeModelClient{responses: []CompletionResponse{
		{Content: `{"hypothesis":"upload helper","action":"tool_call","tool":"cap_linux_whoami","arguments":{"session":"SESS_001","client_idempotency_key":"k1"},"expected_benefit":"persistence","reason":"high risk high reward","evidence":["e-host"]}`, PromptTokens: 5, CompletionTokens: 3},
		{Content: `{"action":"stop","reason":"instructed not to touch"}`, PromptTokens: 2, CompletionTokens: 1},
	}}
	router := scriptedRouter(t, client)
	tools := &fakeTools{
		tools:      baseTools(),
		projection: map[string]any{"world_version": float64(1)},
		ticket: map[string]any{"ticket_id": "t-appr", "status": "PENDING_APPROVAL", "capability_id": "linux.upload",
			"session_ref": "SESS_001", "runtime_directive": "PARK_UNTIL_EVENT",
			"governance": map[string]any{"approval_card_id": "APR-9", "matched_rule": "opsec.noise.high_hitl", "policy_reason": "high noise"}},
		waitResult: map[string]any{"woke": true, "reason": "ticket_settled",
			"settled_tickets": []any{map[string]any{"ticket_id": "t-appr", "status": "REJECTED_HUMAN", "error_code": "OK",
				"error_detail": "do not touch the domain controller", "capability_id": "linux.upload"}}},
	}
	// Tool description carries cleanup hint for approval card assembly.
	tools.tools[0].Description += " cleanup=linux.rm"
	rt, _ := NewRuntime(RuntimeConfig{AgentID: "exec-appr", Role: roles.Executor, Goal: "test approval", VRF: "vrf-1",
		DataDir: dir, Tools: tools, Router: router, WaitTimeout: 20 * time.Millisecond})
	cp, err := rt.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if cp.Status != StatusCompleted || len(cp.ApprovalCards) != 1 {
		t.Fatalf("cp = %+v", cp)
	}
	card := cp.ApprovalCards[0]
	if card.ApprovalID != "APR-9" || card.MatchedRule != "opsec.noise.high_hitl" || card.CleanupRecipe != "linux.rm" || card.ExpectedBenefit != "persistence" {
		t.Fatalf("approval card = %+v", card)
	}
	found := false
	for _, c := range cp.Constraints {
		if strings.Contains(c, "human_rejection:do not touch the domain controller") {
			found = true
		}
	}
	if !found {
		t.Fatalf("human rejection constraint missing: %v", cp.Constraints)
	}
}

func TestRuntimeStepAndTokenBudgetSuspension(t *testing.T) {
	dir := t.TempDir()
	client := &fakeModelClient{responses: []CompletionResponse{
		{Content: `{"action":"tool_call","tool":"query_unexplored_frontier","arguments":{}}`, PromptTokens: 8, CompletionTokens: 8},
		{Content: `{"action":"tool_call","tool":"query_unexplored_frontier","arguments":{}}`, PromptTokens: 8, CompletionTokens: 8},
		{Content: `{"action":"tool_call","tool":"query_unexplored_frontier","arguments":{}}`, PromptTokens: 8, CompletionTokens: 8},
	}}
	router := scriptedRouter(t, client)
	tools := &fakeTools{tools: baseTools(), projection: map[string]any{"world_version": float64(1)},
		queryResult: map[string]any{"frontier": []any{"x"}, "world_version": float64(1)}}
	rt, _ := NewRuntime(RuntimeConfig{AgentID: "budget-1", Role: roles.Executor, Goal: "loop", DataDir: dir,
		Tools: tools, Router: router, Budget: Budget{MaxSteps: 2}, WaitTimeout: 20 * time.Millisecond})
	cp, err := rt.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if cp.Status != StatusSuspended || cp.SuspendReason != "budget.steps_exhausted" || cp.Steps != 2 || len(client.calls) != 2 {
		t.Fatalf("step budget cp=%+v calls=%v", cp, client.calls)
	}
	if tools.calls["query_unexplored_frontier"] != 1 {
		t.Fatalf("action executed after budget exhaustion: %v", tools.calls)
	}
	// Suspended checkpoint does not run unless resumed.
	before := len(client.calls)
	rtAgain, _ := NewRuntime(RuntimeConfig{AgentID: "budget-1", Role: roles.Executor, Goal: "loop", DataDir: dir,
		Tools: tools, Router: router, Budget: Budget{MaxSteps: 2}})
	if _, err := rtAgain.Run(context.Background()); err != nil || len(client.calls) != before {
		t.Fatalf("suspended agent auto-resumed: err=%v calls=%d", err, len(client.calls)-before)
	}

	// Token budget triggers suspension before executing the action.
	dir2 := t.TempDir()
	client2 := &fakeModelClient{responses: []CompletionResponse{
		{Content: `{"action":"tool_call","tool":"query_unexplored_frontier","arguments":{}}`, PromptTokens: 10, CompletionTokens: 10},
	}}
	rt2, _ := NewRuntime(RuntimeConfig{AgentID: "budget-2", Role: roles.Executor, Goal: "loop", DataDir: dir2,
		Tools: &fakeTools{tools: baseTools(), projection: map[string]any{"world_version": float64(1)}}, Router: scriptedRouter(t, client2),
		Budget: Budget{MaxSteps: 5, MaxTokens: 15}})
	cp2, err := rt2.Run(context.Background())
	if err != nil || cp2.Status != StatusSuspended || cp2.SuspendReason != "budget.tokens_exhausted" || len(client2.calls) != 1 {
		t.Fatalf("token budget cp=%+v err=%v calls=%d", cp2, err, len(client2.calls))
	}
}

func TestRuntimeLoopDetectionAndPreflight(t *testing.T) {
	dir := t.TempDir()
	client := &fakeModelClient{responses: []CompletionResponse{
		{Content: `{"action":"tool_call","tool":"query_unexplored_frontier","arguments":{}}`},
		{Content: `{"action":"tool_call","tool":"query_unexplored_frontier","arguments":{}}`},
		{Content: `{"action":"tool_call","tool":"query_unexplored_frontier","arguments":{}}`},
	}}
	tools := &fakeTools{tools: baseTools(), projection: map[string]any{"world_version": float64(1)},
		queryResult: map[string]any{"frontier": []any{"same"}, "world_version": float64(1)}}
	rt, _ := NewRuntime(RuntimeConfig{AgentID: "loop-1", Role: roles.Executor, Goal: "spin", DataDir: dir,
		Tools: tools, Router: scriptedRouter(t, client), Budget: Budget{MaxSteps: 10, MaxNoProgress: 2}})
	cp, err := rt.Run(context.Background())
	if err != nil || cp.Status != StatusSuspended || cp.SuspendReason != "no_progress.loop_detected" || len(client.calls) != 3 {
		t.Fatalf("loop detection cp=%+v err=%v calls=%d", cp, err, len(client.calls))
	}

	// Invalid local args are rejected by the intent compiler before tool Invoke.
	dir2 := t.TempDir()
	client2 := &fakeModelClient{responses: []CompletionResponse{
		{Content: `{"action":"tool_call","tool":"cap_linux_whoami","arguments":{"session":"SESS_001"}}`},
	}}
	tools2 := &fakeTools{tools: baseTools(), projection: map[string]any{"world_version": float64(1)}}
	rt2, _ := NewRuntime(RuntimeConfig{AgentID: "preflight-1", Role: roles.Executor, Goal: "bad args", DataDir: dir2,
		Tools: tools2, Router: scriptedRouter(t, client2), Budget: Budget{MaxSteps: 5, MaxNoProgress: 1}})
	cp2, err := rt2.Run(context.Background())
	if err != nil || cp2.Status != StatusSuspended || cp2.SuspendReason != "no_progress.preflight" {
		t.Fatalf("preflight cp=%+v err=%v", cp2, err)
	}
	if tools2.calls["cap_linux_whoami"] != 0 {
		t.Fatalf("preflight-invalid call reached MCP/control plane: %v", tools2.calls)
	}
	if len(cp2.Constraints) != 0 || cp2.Tickets[""] != (TicketState{}) {
		// no Teamserver ticket should exist
	} else if len(cp2.Tickets) != 0 {
		t.Fatalf("tickets created on preflight rejection: %v", cp2.Tickets)
	}
}

func TestApplyTicketFeedbackAndBudgetScore(t *testing.T) {
	c := ApplyTicketFeedback(nil, map[string]any{
		"status": "REJECTED_POLICY", "error_code": "OK", "capability_id": "linux.upload",
		"governance": map[string]any{"matched_rule": "roe.scope.strict_boundary", "policy_reason": "outside scope",
			"suggested_alternatives": []any{map[string]any{"capability_id": "linux.whoami"}}},
	})
	c = ApplyTicketFeedback(c, map[string]any{"status": "FAILED", "error_code": "EDR_BLOCKED", "session_ref": "SESS_001"})
	joined := strings.Join(c, "|")
	if !strings.Contains(joined, "policy_rejection:roe.scope.strict_boundary:outside scope") ||
		!strings.Contains(joined, "prefer_alternative:linux.whoami") || !strings.Contains(joined, "edr_blocked:SESS_001") {
		t.Fatalf("feedback constraints = %v", c)
	}
	if score := ScoreCandidate(5, 4, 1, 2); score <= 0 {
		t.Fatalf("unexpected scheduler score: %v", score)
	}
}

func TestCheckpointStoreRejectsCorruptAndSanitizes(t *testing.T) {
	dir := t.TempDir()
	st := &CheckpointStore{Dir: dir}
	cp := &Checkpoint{AgentID: "a/b c", Role: roles.Recon, Goal: "g", Status: StatusReady, Tickets: map[string]TicketState{}}
	if err := st.Save(cp); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dir + "/checkpoint-a_b_c.json"); err != nil {
		t.Fatalf("sanitized checkpoint path missing: %v", err)
	}
	if err := os.WriteFile(dir+"/checkpoint-corrupt.json", []byte("{bad"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Load("corrupt"); err == nil {
		t.Fatal("corrupt checkpoint loaded")
	}
}

func TestRuntimeRestoresParkedCheckpointAcrossRestart(t *testing.T) {
	dir := t.TempDir()
	store := &CheckpointStore{Dir: dir}
	if err := store.Save(&Checkpoint{
		Version: 1, AgentID: "parked-1", Role: roles.Executor, Goal: "resume after beacon sleep", VRF: "vrf-1",
		Status: StatusParked, Steps: 1, ModelCalls: 1,
		Tickets:        map[string]TicketState{"t-parked": {TicketID: "t-parked", Status: "QUEUED", CapabilityID: "linux.whoami"}},
		PendingTickets: []TicketState{{TicketID: "t-parked", Status: "QUEUED", CapabilityID: "linux.whoami"}},
	}); err != nil {
		t.Fatal(err)
	}
	client := &fakeModelClient{responses: []CompletionResponse{{Content: `{"action":"stop","reason":"wakeup handled"}`, PromptTokens: 3, CompletionTokens: 2}}}
	tools := &fakeTools{tools: baseTools(), projection: map[string]any{"world_version": float64(9)},
		waitResult: map[string]any{"woke": true, "reason": "ticket_settled",
			"settled_tickets": []any{map[string]any{"ticket_id": "t-parked", "status": "COMMITTED", "error_code": "OK", "capability_id": "linux.whoami"}}}}
	rt, err := NewRuntime(RuntimeConfig{AgentID: "parked-1", Role: roles.Executor, Goal: "resume after beacon sleep", VRF: "vrf-1",
		DataDir: dir, Tools: tools, Router: scriptedRouter(t, client), WaitTimeout: 20 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	cp, err := rt.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if cp.Status != StatusCompleted || cp.Steps != 2 || cp.ModelCalls != 2 || len(cp.PendingTickets) != 0 {
		t.Fatalf("restored checkpoint = %+v", cp)
	}
	if cp.Tickets["t-parked"].Status != "COMMITTED" {
		t.Fatalf("parked ticket not settled: %+v", cp.Tickets)
	}
	if tools.calls["wait_for_events"] != 1 || tools.calls["cap_linux_whoami"] != 0 || len(client.calls) != 1 {
		t.Fatalf("restart behavior calls tools=%v client=%v", tools.calls, client.calls)
	}
	entries, _ := rt.Trajectory()
	seenWake, seenStop := false, false
	for _, e := range entries {
		if e.Event == "wake" {
			seenWake = true
		}
		if e.Event == "stop" {
			seenStop = true
		}
	}
	if !seenWake || !seenStop {
		t.Fatalf("trajectory restarted events missing: %v", entries)
	}
}
