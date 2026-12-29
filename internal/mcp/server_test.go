package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/capability"
	"github.com/cyberstrike/cyberstrike/internal/redact"
	"github.com/cyberstrike/cyberstrike/internal/roles"
)

type fakeControl struct {
	pb.ControlServiceClient
	mu          sync.Mutex
	caps        []*pb.CapabilityInfo
	graph       *pb.GetWorldGraphResponse
	tasks       map[string]*pb.Task
	createCalls []*pb.CreateTaskRequest
	events      []*pb.Event
	nextSeq     uint64
	artifacts   map[string][]byte
	leases      map[string]*pb.SessionLease
	runCalls    []*pb.RunPlaybookRequest
}

func newFakeControl() *fakeControl {
	f := &fakeControl{tasks: map[string]*pb.Task{}, artifacts: map[string][]byte{}, leases: map[string]*pb.SessionLease{}}
	for _, b := range capability.List() {
		f.caps = append(f.caps, &pb.CapabilityInfo{
			Id: b.ID, Version: b.Version, Summary: b.Summary, ParamsSchemaJson: b.ParamsSchemaJSON,
			NoiseTier: b.NoiseTier, Delivery: b.Delivery, ManifestJson: capability.ManifestJSON(b),
		})
	}
	disabled := capability.Builtin{
		ID: "linux.ai_disabled", Version: "0.1.0", Summary: "AI-forbidden test capability",
		ParamsSchemaJSON: `{"type":"object","properties":{},"additionalProperties":false}`,
		NoiseTier:        1, Delivery: pb.DeliverySemantics_DELIVERY_SEMANTICS_AT_LEAST_ONCE,
		OutputNormalizer: "norm.test.v1", AIAllowed: false,
		LeaseMode: pb.LeaseMode_LEASE_MODE_SHARED_READ, ExecUnit: pb.ExecUnit_EXEC_UNIT_NATIVE,
		OS: []string{"linux"}, Arch: []string{"amd64"},
	}
	f.caps = append(f.caps, &pb.CapabilityInfo{
		Id: disabled.ID, Version: disabled.Version, Summary: disabled.Summary,
		ParamsSchemaJson: disabled.ParamsSchemaJSON, NoiseTier: disabled.NoiseTier,
		Delivery: disabled.Delivery, ManifestJson: capability.ManifestJSON(disabled),
	})
	f.graph = &pb.GetWorldGraphResponse{
		WorldVersion: 3,
		Nodes: []*pb.GraphNode{
			{EntityId: "e-sess", EntityType: "ENTITY_TYPE_SESSION", VrfId: "vrf-1", Epoch: 1,
				PropsJson: `{"entity_id":"e-sess","entity_type":"ENTITY_TYPE_SESSION","session":{"session_id":"raw-session-1","state":"SESSION_STATE_ONLINE"}}`},
			{EntityId: "e-host", EntityType: "ENTITY_TYPE_HOST", VrfId: "vrf-1", Epoch: 1,
				PropsJson: `{"entity_id":"e-host","entity_type":"ENTITY_TYPE_HOST","host":{"hostname":"Acme-Prod-DB01.acme.corp","os_build":"Ubuntu"}}`},
			{EntityId: "e-id", EntityType: "ENTITY_TYPE_IDENTITY", VrfId: "vrf-1", Epoch: 1,
				PropsJson: `{"entity_id":"e-id","entity_type":"ENTITY_TYPE_IDENTITY","identity":{"name":"svc-admin","is_privileged":true}}`},
			{EntityId: "e-sec", EntityType: "ENTITY_TYPE_SECRET", VrfId: "vrf-1", Epoch: 1,
				PropsJson: `{"entity_id":"e-sec","entity_type":"ENTITY_TYPE_SECRET","secret":{"secret_id":"vault://secret/7","kind":"SECRET_KIND_PASSWORD"}}`},
		},
		Edges: []*pb.GraphEdge{
			{EdgeId: "edge-1", SrcEntityId: "e-sess", DstEntityId: "e-host", EdgeType: "EDGE_TYPE_CONTROLS"},
			{EdgeId: "edge-2", SrcEntityId: "e-id", DstEntityId: "e-sec", EdgeType: "EDGE_TYPE_VALID_ACCESS"},
		},
	}
	return f
}

func (f *fakeControl) ListCapabilities(_ context.Context, _ *pb.ListCapabilitiesRequest, _ ...grpc.CallOption) (*pb.ListCapabilitiesResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return &pb.ListCapabilitiesResponse{Capabilities: append([]*pb.CapabilityInfo(nil), f.caps...)}, nil
}

func (f *fakeControl) GetWorldGraph(_ context.Context, req *pb.GetWorldGraphRequest, _ ...grpc.CallOption) (*pb.GetWorldGraphResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if req.GetVrfId() == "" || req.GetVrfId() == "vrf-1" {
		return f.graph, nil
	}
	return &pb.GetWorldGraphResponse{}, nil
}

func (f *fakeControl) ListSessions(_ context.Context, _ *pb.ListSessionsRequest, _ ...grpc.CallOption) (*pb.ListSessionsResponse, error) {
	return &pb.ListSessionsResponse{Sessions: []*pb.SessionSummary{{SessionId: "raw-session-1", SleepSec: 2, State: "ONLINE"}}}, nil
}

func (f *fakeControl) CreateTask(_ context.Context, req *pb.CreateTaskRequest, _ ...grpc.CallOption) (*pb.CreateTaskResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.createCalls = append(f.createCalls, req)
	state := pb.TaskState_TASK_STATE_QUEUED
	verdict := &pb.PolicyVerdict{Verdict: pb.PolicyVerdictKind_POLICY_VERDICT_KIND_ALLOW, MatchedRuleId: "allow.read"}
	if req.GetCapabilityId() == "linux.upload" {
		state = pb.TaskState_TASK_STATE_PENDING_APPROVAL
		verdict = &pb.PolicyVerdict{Verdict: pb.PolicyVerdictKind_POLICY_VERDICT_KIND_REQUIRE_HITL, MatchedRuleId: "opsec.noise.high_hitl",
			Reason: "high noise", CanEscalateToHitl: true,
			SuggestedAlternatives: []*pb.PolicyAlternative{{CapabilityId: "linux.stat", Version: "0.1.0", NoiseTier: 1, Why: "lower noise"}}}
	}
	tk := &pb.Task{
		TaskId: "ticket-" + req.GetCapabilityId(), SessionId: req.GetSessionId(), CapabilityId: req.GetCapabilityId(),
		State: state, FencingToken: req.GetFencingToken(), PolicyVerdict: verdict, EnvelopeId: req.GetEnvelopeId(),
		ApprovalId: "", CreatedAt: timestamppb.Now(),
	}
	if state == pb.TaskState_TASK_STATE_PENDING_APPROVAL {
		tk.ApprovalId = "APR-1"
	}
	f.tasks[tk.TaskId] = tk
	return &pb.CreateTaskResponse{Task: tk}, nil
}

func (f *fakeControl) GetTask(_ context.Context, req *pb.GetTaskRequest, _ ...grpc.CallOption) (*pb.GetTaskResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	tk, ok := f.tasks[req.GetTaskId()]
	if !ok {
		return nil, errors.New("not found")
	}
	return &pb.GetTaskResponse{Task: tk}, nil
}

func (f *fakeControl) ListEvents(_ context.Context, req *pb.ListEventsRequest, _ ...grpc.CallOption) (*pb.ListEventsResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	resp := &pb.ListEventsResponse{}
	for _, ev := range f.events {
		if ev.GetSeq() > req.GetSinceSeq() {
			resp.Events = append(resp.Events, ev)
			if req.GetLimit() > 0 && uint32(len(resp.Events)) >= req.GetLimit() {
				break
			}
		}
	}
	return resp, nil
}

func (f *fakeControl) addEvent(topic, aggType, aggID string, payload map[string]any) *pb.Event {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nextSeq++
	raw, _ := json.Marshal(payload)
	ev := &pb.Event{Seq: f.nextSeq, Topic: topic, AggregateType: aggType, AggregateId: aggID,
		OccurredAt: timestamppb.Now(), PayloadJson: raw}
	f.events = append(f.events, ev)
	return ev
}

func (f *fakeControl) ListPolicyRules(_ context.Context, _ *pb.ListPolicyRulesRequest, _ ...grpc.CallOption) (*pb.ListPolicyRulesResponse, error) {
	return &pb.ListPolicyRulesResponse{PolicyVersion: "v1", RoeVersion: "roe1",
		Rules: []*pb.PolicyRuleInfo{{Id: "roe.scope", Track: "ROE", Priority: 1, Action: "HARD_DENY"}}}, nil
}

func (f *fakeControl) ListEnvelopes(_ context.Context, _ *pb.ListEnvelopesRequest, _ ...grpc.CallOption) (*pb.ListEnvelopesResponse, error) {
	return &pb.ListEnvelopesResponse{Envelopes: []*pb.TacticalEnvelope{{
		EnvelopeId: "env-1", CapabilityIds: []string{"linux.upload"}, MaxNoiseTier: 3,
		RiskBudget: 100, RiskSpent: 30, Status: "ACTIVE", TargetCidrs: []string{"10.1.2.0/24"},
	}}}, nil
}

func (f *fakeControl) AcquireLease(_ context.Context, req *pb.AcquireLeaseRequest, _ ...grpc.CallOption) (*pb.AcquireLeaseResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	l := &pb.SessionLease{SessionId: req.GetSessionId(), LockMode: req.GetLockMode(), HolderId: "ai-agent",
		HolderPriority: 3, FencingToken: 7, LeasePhase: req.GetPhase(), ExpiresAt: timestamppb.Now()}
	f.leases[req.GetSessionId()] = l
	return &pb.AcquireLeaseResponse{Lease: l}, nil
}

func (f *fakeControl) ReleaseLease(_ context.Context, req *pb.ReleaseLeaseRequest, _ ...grpc.CallOption) (*pb.ReleaseLeaseResponse, error) {
	l := &pb.SessionLease{SessionId: req.GetSessionId(), LockMode: pb.LeaseMode_LEASE_MODE_FREE, FencingToken: req.GetFencingToken() + 1}
	return &pb.ReleaseLeaseResponse{Lease: l}, nil
}

func (f *fakeControl) RenewLease(_ context.Context, req *pb.RenewLeaseRequest, _ ...grpc.CallOption) (*pb.RenewLeaseResponse, error) {
	l := &pb.SessionLease{SessionId: req.GetSessionId(), LockMode: pb.LeaseMode_LEASE_MODE_EXCLUSIVE_MUTATE, FencingToken: req.GetFencingToken()}
	return &pb.RenewLeaseResponse{Lease: l}, nil
}

func (f *fakeControl) CancelTask(_ context.Context, req *pb.CancelTaskRequest, _ ...grpc.CallOption) (*pb.CancelTaskResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	tk := f.tasks[req.GetTaskId()]
	if tk == nil {
		return nil, errors.New("not found")
	}
	tk.State = pb.TaskState_TASK_STATE_CANCELLED_LOCAL
	return &pb.CancelTaskResponse{Task: tk}, nil
}

func (f *fakeControl) ListPayloads(_ context.Context, _ *pb.ListPayloadsRequest, _ ...grpc.CallOption) (*pb.ListPayloadsResponse, error) {
	return &pb.ListPayloadsResponse{Payloads: []*pb.PayloadRecord{{PayloadId: "p-1", Name: "payload.bin", Sha256: "abc"}}}, nil
}

func (f *fakeControl) ListPlaybooks(_ context.Context, _ *pb.ListPlaybooksRequest, _ ...grpc.CallOption) (*pb.ListPlaybooksResponse, error) {
	return &pb.ListPlaybooksResponse{Playbooks: []*pb.Playbook{
		{Id: "recon-playbook", Name: "Recon PB", ErrorPolicy: "continue_on_error", MaxNoiseTier: 2, Builtin: true,
			Nodes: []*pb.PlaybookNode{{Id: "who", CapabilityId: "linux.whoami", ParamsJson: "{}"}, {Id: "host", CapabilityId: "linux.hostname", ParamsJson: "{}"}}},
		{Id: "forbidden-ai", Name: "Forbidden PB", Nodes: []*pb.PlaybookNode{{Id: "x", CapabilityId: "linux.ai_disabled", ParamsJson: "{}"}}},
		{Id: "high-noise", Name: "Upload PB", Nodes: []*pb.PlaybookNode{{Id: "up", CapabilityId: "linux.upload", ParamsJson: "{}", RequiresParams: []string{"path", "data_base64"}}}},
	}}, nil
}

func (f *fakeControl) RunPlaybook(_ context.Context, req *pb.RunPlaybookRequest, _ ...grpc.CallOption) (*pb.RunPlaybookResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.runCalls = append(f.runCalls, req)
	run := &pb.PlaybookRun{RunId: "run-" + req.GetPlaybookId(), PlaybookId: req.GetPlaybookId(), SessionId: req.GetSessionId(),
		TraceId: "trace-" + req.GetPlaybookId(), ActorKind: "AI_AGENT", ActorId: "mcp-agent", Submitted: 2}
	run.Results = []*pb.PlaybookNodeResult{
		{NodeId: "who", CapabilityId: "linux.whoami", Status: "submitted", TaskId: "ticket-who", State: "TASK_STATE_PENDING_APPROVAL"},
		{NodeId: "host", CapabilityId: "linux.hostname", Status: "submitted", TaskId: "ticket-host", State: "TASK_STATE_PENDING_APPROVAL"},
	}
	return &pb.RunPlaybookResponse{PlaybookId: req.GetPlaybookId(), Run: run}, nil
}

func newTestServer(t *testing.T, f *fakeControl, role roles.Role) (*Server, *redact.Redactor) {
	t.Helper()
	r, err := redact.Open("", redact.ModeSemantic)
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(Config{Client: f, Redactor: r, Role: role, PollInterval: 10 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	return s, r
}

func rpcCall(t *testing.T, s *Server, method string, params any) map[string]any {
	t.Helper()
	raw, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	resp := s.HandleRequest(context.Background(), raw)
	if resp == nil {
		t.Fatalf("%s returned no response", method)
	}
	var out map[string]any
	if err := json.Unmarshal(resp, &out); err != nil {
		t.Fatalf("%s invalid response: %v %s", method, err, resp)
	}
	if out["error"] != nil {
		t.Fatalf("%s rpc error: %v", method, out["error"])
	}
	res, _ := out["result"].(map[string]any)
	return res
}

func TestToolsFilteredSortedAndSafe(t *testing.T) {
	f := newFakeControl()
	execSrv, _ := newTestServer(t, f, roles.Executor)
	initRes := rpcCall(t, execSrv, "initialize", map[string]any{"protocolVersion": "2025-03-26"})
	if initRes["protocolVersion"] != "2025-03-26" {
		t.Fatalf("init = %v", initRes)
	}
	first := rpcCall(t, execSrv, "tools/list", map[string]any{})
	second := rpcCall(t, execSrv, "tools/list", map[string]any{})
	b1, _ := json.Marshal(first)
	b2, _ := json.Marshal(second)
	if string(b1) != string(b2) {
		t.Fatal("tools/list not deterministic")
	}
	var names []string
	for _, raw := range first["tools"].([]any) {
		m := raw.(map[string]any)
		names = append(names, m["name"].(string))
	}
	for i := 1; i < len(names); i++ {
		if names[i-1] > names[i] {
			t.Fatalf("tools not sorted: %v", names)
		}
	}
	joined := strings.Join(names, ",")
	for _, want := range []string{"cap_linux_whoami", "cap_linux_upload", "wait_for_events", "query_world_graph", "acquire_session_lease"} {
		if !strings.Contains(joined, want) {
			t.Errorf("executor tool list missing %s: %v", want, names)
		}
	}
	for _, forbid := range []string{"revoke", "shred", "issue", "publish", "approve", "decide_approval", "ai_disabled"} {
		if strings.Contains(strings.ToLower(joined), forbid) {
			t.Errorf("forbidden tool exposed (%s): %v", forbid, names)
		}
	}
	// Planner has no target-execution capability tools.
	planner, _ := newTestServer(t, f, roles.Planner)
	pRes := rpcCall(t, planner, "tools/list", map[string]any{})
	pNames := []string{}
	for _, raw := range pRes["tools"].([]any) {
		pNames = append(pNames, raw.(map[string]any)["name"].(string))
	}
	for _, n := range pNames {
		if strings.HasPrefix(n, "cap_") || n == "acquire_session_lease" || n == "cancel_task" {
			t.Errorf("planner got execution tool %s: %v", n, pNames)
		}
	}
	// Recon gets only low-noise non-mutating capabilities.
	recon, _ := newTestServer(t, f, roles.Recon)
	rRes := rpcCall(t, recon, "tools/list", map[string]any{})
	rNames := strings.Join(func() []string {
		var out []string
		for _, raw := range rRes["tools"].([]any) {
			out = append(out, raw.(map[string]any)["name"].(string))
		}
		return out
	}(), ",")
	if !strings.Contains(rNames, "cap_linux_whoami") || !strings.Contains(rNames, "cap_linux_cat") || strings.Contains(rNames, "cap_linux_upload") {
		t.Errorf("recon filtering wrong: %s", rNames)
	}
	if strings.Contains(rNames, "ai_disabled") {
		t.Errorf("AI-disallowed capability exposed: %s", rNames)
	}
}

func TestCapabilityToolTicketRestoreAndReject(t *testing.T) {
	f := newFakeControl()
	srv, red := newTestServer(t, f, roles.Executor)
	hostSyn, _ := red.ProjectHostname("db01.corp.local")
	ctx := context.Background()
	// First read projection to populate SESS mapping.
	proj := rpcCall(t, srv, "tools/call", map[string]any{"name": "query_world_graph", "arguments": map[string]any{"vrf_id": "vrf-1"}})
	if proj["isError"] == true {
		t.Fatalf("query_world_graph failed: %v", proj)
	}
	sc := proj["structuredContent"].(map[string]any)
	trustedRaw, _ := json.Marshal(sc)
	if strings.Contains(string(trustedRaw), "raw-session-1") || strings.Contains(string(trustedRaw), "Acme-Prod-DB01") {
		t.Fatalf("projection leaked raw identifiers: %s", trustedRaw)
	}
	// Find synthetic session token.
	sessSyn := ""
	for _, raw := range sc["trusted_delta"].(map[string]any)["entities"].([]any) {
		e := raw.(map[string]any)
		if e["entity_type"] == "SESSION" {
			sessSyn = e["id"].(string)
		}
	}
	if sessSyn == "" {
		t.Fatalf("no synthetic session in projection: %s", trustedRaw)
	}
	// Dynamic call restores synthetic tokens before CreateTask and returns an async ticket.
	pathSyn := "/etc/" + hostSyn + "/app.conf"
	res := rpcCall(t, srv, "tools/call", map[string]any{
		"name": "cap_linux_cat", "arguments": map[string]any{
			"session": sessSyn, "client_idempotency_key": "idem-1", "path": pathSyn, "max_bytes": 100,
		},
	})
	if res["isError"] == true {
		t.Fatalf("cap_linux_cat failed: %v", res)
	}
	if len(f.createCalls) != 1 {
		t.Fatalf("CreateTask calls = %d", len(f.createCalls))
	}
	call := f.createCalls[0]
	if call.GetSessionId() != "raw-session-1" || call.GetForce() {
		t.Fatalf("session/force not restored: session=%q force=%v", call.GetSessionId(), call.GetForce())
	}
	var params map[string]any
	_ = json.Unmarshal(call.GetParamsJson(), &params)
	if !strings.Contains(params["path"].(string), "db01.corp.local") || strings.Contains(params["path"].(string), hostSyn) {
		t.Fatalf("params not restored: %s", call.GetParamsJson())
	}
	ticket := res["structuredContent"].(map[string]any)
	if ticket["ticket_id"] == "" || ticket["status"] != "QUEUED" || ticket["session_ref"] != sessSyn {
		t.Fatalf("ticket = %v", ticket)
	}
	if ticket["runtime_directive"] != "PARK_UNTIL_EVENT" {
		t.Fatalf("directive = %v", ticket["runtime_directive"])
	}

	// High-noise capability -> PENDING_APPROVAL ticket with approval card id.
	upRes := rpcCall(t, srv, "tools/call", map[string]any{
		"name": "cap_linux_upload", "arguments": map[string]any{
			"session": sessSyn, "client_idempotency_key": "idem-2",
			"path": "/tmp/out.txt", "data_base64": "aGk=",
		},
	})
	if upRes["isError"] == true {
		t.Fatalf("upload tool failed: %v", upRes)
	}
	upTicket := upRes["structuredContent"].(map[string]any)
	if upTicket["status"] != "PENDING_APPROVAL" || upTicket["governance"].(map[string]any)["approval_card_id"] != "APR-1" {
		t.Fatalf("approval ticket = %v", upTicket)
	}

	// Hallucinated synthetic token must be rejected atomically before CreateTask.
	before := len(f.createCalls)
	bad := rpcCall(t, srv, "tools/call", map[string]any{
		"name": "cap_linux_cat", "arguments": map[string]any{
			"session": sessSyn, "client_idempotency_key": "idem-bad", "path": "/etc/H_FAKE_999/conf",
		},
	})
	if bad["isError"] != true {
		t.Fatalf("hallucinated token accepted: %v", bad)
	}
	if got := bad["structuredContent"].(map[string]any)["error"]; got != "E_UNMAPPED_REDACTION_TOKEN" {
		t.Fatalf("error code = %v", got)
	}
	if len(f.createCalls) != before {
		t.Fatal("CreateTask called despite hallucinated token")
	}
	// force is always rejected.
	force := rpcCall(t, srv, "tools/call", map[string]any{
		"name": "cap_linux_cat", "arguments": map[string]any{
			"session": sessSyn, "client_idempotency_key": "idem-force", "path": "/tmp/x", "force": true,
		},
	})
	if force["isError"] != true || force["structuredContent"].(map[string]any)["error"] != "E_FORBIDDEN" {
		t.Fatalf("force not rejected: %v", force)
	}
	// Recon cannot call upload directly even if it guesses the name.
	recon, _ := newTestServer(t, f, roles.Recon)
	denied := rpcCall(t, recon, "tools/call", map[string]any{
		"name": "cap_linux_upload", "arguments": map[string]any{
			"session": "raw-session-1", "client_idempotency_key": "idem-recon",
			"path": "/tmp/x", "data_base64": "aGk=",
		},
	})
	if denied["isError"] != true || denied["structuredContent"].(map[string]any)["error"] != "E_FORBIDDEN" {
		t.Fatalf("recon upload not denied: %v", denied)
	}
	_ = ctx
}

func TestResourcesAndAttackPaths(t *testing.T) {
	f := newFakeControl()
	srv, _ := newTestServer(t, f, roles.Executor)
	res := rpcCall(t, srv, "resources/list", map[string]any{})
	raw, _ := json.Marshal(res["resources"])
	if !strings.Contains(string(raw), "world://vrf/vrf-1/graph") || !strings.Contains(string(raw), "world://vrf/vrf-1/roe") {
		t.Fatalf("resources list = %s", raw)
	}
	read := rpcCall(t, srv, "resources/read", map[string]any{"uri": "world://vrf/vrf-1/graph"})
	contents := read["contents"].([]any)
	text := contents[0].(map[string]any)["text"].(string)
	if strings.Contains(text, "raw-session-1") || strings.Contains(text, "Acme-Prod-DB01") || !strings.Contains(text, "untrusted_target_data_fence") {
		t.Fatalf("graph resource leaked/not fenced: %s", text)
	}
	roe := rpcCall(t, srv, "resources/read", map[string]any{"uri": "world://vrf/vrf-1/roe"})
	roeText := roe["contents"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(roeText, "roe.scope") || !strings.Contains(roeText, "198.18.") || strings.Contains(roeText, "10.1.2.0") {
		t.Fatalf("roe resource redaction/representation wrong: %s", roeText)
	}
	paths := rpcCall(t, srv, "tools/call", map[string]any{"name": "query_attack_paths", "arguments": map[string]any{"vrf_id": "vrf-1"}})
	sc := paths["structuredContent"].(map[string]any)
	if len(sc["paths"].([]any)) == 0 {
		t.Fatalf("attack paths empty: %v", sc)
	}
	if _, ok := sc["algorithm"]; !ok {
		t.Fatalf("missing algorithm marker: %v", sc)
	}
	_ = context.Background()
}

func TestWaitForEventsWakesOnSettlement(t *testing.T) {
	f := newFakeControl()
	srv, _ := newTestServer(t, f, roles.Executor)
	ctx := context.Background()
	create, err := f.CreateTask(ctx, &pb.CreateTaskRequest{SessionId: "raw-session-1", CapabilityId: "linux.whoami", IdempotencyKey: "w1"})
	if err != nil {
		t.Fatal(err)
	}
	tid := create.GetTask().GetTaskId()
	// Baseline event so latestSeq advances.
	f.addEvent("task.state_changed", "task", "old", map[string]any{"task_id": "old", "state": "QUEUED"})
	go func() {
		time.Sleep(60 * time.Millisecond)
		f.mu.Lock()
		tk := f.tasks[tid]
		tk.State = pb.TaskState_TASK_STATE_COMMITTED
		f.mu.Unlock()
		f.addEvent("task.state_changed", "task", tid, map[string]any{
			"task_id": tid, "state": "COMMITTED", "error_code": "OK", "capability_id": "linux.whoami", "session_id": "raw-session-1",
		})
	}()
	start := time.Now()
	res := rpcCall(t, srv, "tools/call", map[string]any{"name": "wait_for_events", "arguments": map[string]any{
		"tickets": []string{tid}, "timeout_seconds": 2,
	}})
	elapsed := time.Since(start)
	if res["isError"] == true {
		t.Fatalf("wait failed: %v", res)
	}
	out := res["structuredContent"].(map[string]any)
	if out["woke"] != true || out["reason"] != "ticket_settled" || elapsed < 40*time.Millisecond {
		t.Fatalf("wait result woke=%v reason=%v elapsed=%s", out["woke"], out["reason"], elapsed)
	}
	settled := out["settled_tickets"].([]any)
	if len(settled) != 1 || settled[0].(map[string]any)["status"] != "COMMITTED" {
		t.Fatalf("settled = %v", settled)
	}
	// Already-terminal ticket returns immediately.
	start = time.Now()
	again := rpcCall(t, srv, "tools/call", map[string]any{"name": "wait_for_events", "arguments": map[string]any{
		"tickets": []string{tid}, "timeout_seconds": 1,
	}})
	if time.Since(start) > 100*time.Millisecond || again["structuredContent"].(map[string]any)["woke"] != true {
		t.Fatalf("terminal wait not immediate: %v", again)
	}
}

func TestNotificationsOnEvents(t *testing.T) {
	f := newFakeControl()
	srv, _ := newTestServer(t, f, roles.Executor)
	ch, cancel := srv.SubscribeNotifications(16)
	defer cancel()
	_ = rpcCall(t, srv, "resources/subscribe", map[string]any{"uri": "world://vrf/vrf-1/graph"})
	srv.ProcessEvent(&pb.Event{Seq: 1, Topic: "task.state_changed", AggregateType: "task", AggregateId: "t1",
		PayloadJson: []byte(`{"task_id":"t1","state":"COMMITTED","error_code":"OK","capability_id":"linux.whoami","session_id":"raw-session-1"}`)})
	srv.ProcessEvent(&pb.Event{Seq: 2, Topic: "approval.decided", PayloadJson: []byte(`{"task_id":"t2","approval_id":"APR-1","approval_state":"REJECTED","reason":"don't touch DC"}`)})
	srv.ProcessEvent(&pb.Event{Seq: 3, Topic: "lease.preempted", AggregateId: "raw-session-1", PayloadJson: []byte(`{"old_holder":"ai","actor_id":"human","fencing_token":9,"cancelled_tasks":["t3"]}`)})
	srv.ProcessEvent(&pb.Event{Seq: 4, Topic: "world.entity.upserted", PayloadJson: []byte(`{"entity_id":"e1","vrf_id":"vrf-1"}`)})
	srv.ProcessEvent(&pb.Event{Seq: 5, Topic: "entity.split", PayloadJson: []byte(`{"entity_id":"e1"}`)})
	want := map[string]bool{
		"notifications/task_settled": false, "notifications/approval_decided": false,
		"notifications/lease_preempted": false, "notifications/resources/updated": false,
		"notifications/entity_split": false,
	}
	deadline := time.After(time.Second)
	for {
		gotAll := true
		select {
		case n := <-ch:
			if _, ok := want[n.Method]; ok {
				want[n.Method] = true
			}
			if n.Method == "notifications/task_settled" {
				params := n.Params.(map[string]any)
				if params["session_ref"] == "raw-session-1" {
					t.Errorf("notification leaked raw session: %v", params)
				}
			}
		case <-deadline:
			t.Fatalf("missing notifications: %v", want)
		default:
			for _, v := range want {
				gotAll = gotAll && v
			}
			if gotAll {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
}

func TestNotificationsRedactSensitiveFields(t *testing.T) {
	f := newFakeControl()
	srv, _ := newTestServer(t, f, roles.Executor)
	ch, cancel := srv.SubscribeNotifications(16)
	defer cancel()
	srv.ProcessEvent(&pb.Event{Seq: 10, Topic: "approval.decided", PayloadJson: []byte(
		`{"task_id":"t2","approval_id":"APR-1","approval_state":"REJECTED","reason":"do not touch 10.44.9.8 or app01.corp.example","decided_by":"alice"}`)})
	srv.ProcessEvent(&pb.Event{Seq: 11, Topic: "entity.split", AggregateId: "host-10.44.9.8",
		PayloadJson: []byte(`{"host":"app01.corp.example","target":"10.44.9.8","nested":{"list":["db01.secret.corp"]}}`)})
	deadline := time.After(time.Second)
	sawApproval, sawSplit := false, false
	for !sawApproval || !sawSplit {
		select {
		case n := <-ch:
			raw, _ := json.Marshal(n.Params)
			for _, leak := range []string{"10.44.9.8", "app01.corp.example", "db01.secret.corp"} {
				if strings.Contains(string(raw), leak) {
					t.Fatalf("notification %s leaked %q: %s", n.Method, leak, raw)
				}
			}
			switch n.Method {
			case "notifications/approval_decided":
				sawApproval = true
			case "notifications/entity_split":
				sawSplit = true
			}
		case <-deadline:
			t.Fatalf("timed out waiting for redacted notifications (approval=%v split=%v)", sawApproval, sawSplit)
		}
	}
}

func TestTicketErrorDetailTaintFencing(t *testing.T) {
	f := newFakeControl()
	srv, red := newTestServer(t, f, roles.Executor)
	syn, _ := red.ProjectHostname("banner.secret-host.corp")
	failed := srv.ticketFromTask(context.Background(), &pb.Task{
		TaskId: "t-fail", SessionId: "raw-session-1", CapabilityId: "linux.whoami",
		State: pb.TaskState_TASK_STATE_FAILED, ErrorDetail: "target banner.s.secret-host.corp leaked", CreatedAt: timestamppb.Now(),
	})
	if failed["error_detail"] != nil {
		t.Fatalf("untrusted error_detail placed in trusted field: %v", failed)
	}
	payload, _ := failed["untrusted_payload"].(string)
	if payload == "" || strings.Contains(payload, "secret-host.corp") || !strings.Contains(payload, syn[:5]) {
		t.Fatalf("untrusted error detail not fenced/redacted: %v", failed)
	}
	human := srv.ticketFromTask(context.Background(), &pb.Task{
		TaskId: "t-human", SessionId: "raw-session-1", CapabilityId: "linux.upload",
		State: pb.TaskState_TASK_STATE_REJECTED_HUMAN, ErrorDetail: "do not touch the DB", CreatedAt: timestamppb.Now(),
	})
	if human["error_detail"] != "do not touch the DB" {
		t.Fatalf("trusted human rejection detail missing: %v", human)
	}
}

func TestMCPPlaybookListProposeAndRoleFiltering(t *testing.T) {
	f := newFakeControl()
	execSrv, execRed := newTestServer(t, f, roles.Executor)
	tools := rpcCall(t, execSrv, "tools/list", map[string]any{})
	names := map[string]bool{}
	for _, raw := range tools["tools"].([]any) {
		names[raw.(map[string]any)["name"].(string)] = true
	}
	if !names["list_playbooks"] || !names["propose_playbook"] {
		t.Fatalf("executor missing playbook tools: %v", names)
	}
	// Planner must not get execution-proposing playbook tools.
	planner, _ := newTestServer(t, f, roles.Planner)
	pTools := rpcCall(t, planner, "tools/list", map[string]any{})
	for _, raw := range pTools["tools"].([]any) {
		n := raw.(map[string]any)["name"].(string)
		if n == "list_playbooks" || n == "propose_playbook" {
			t.Fatalf("planner unexpectedly exposes %s", n)
		}
	}

	// Executor sees AI-allowed playbooks, hides AI-disallowed ones.
	callTool := func(t *testing.T, srv *Server, name string, args map[string]any) (map[string]any, bool) {
		t.Helper()
		res := rpcCall(t, srv, "tools/call", map[string]any{"name": name, "arguments": args})
		sc, _ := res["structuredContent"].(map[string]any)
		isErr, _ := res["isError"].(bool)
		return sc, isErr
	}
	sc, isErr := callTool(t, execSrv, "list_playbooks", map[string]any{})
	if isErr {
		t.Fatalf("list_playbooks failed: %v", sc)
	}
	ids := map[string]bool{}
	for _, raw := range sc["playbooks"].([]any) {
		m := raw.(map[string]any)
		ids[m["playbook_id"].(string)] = true
	}
	if !ids["recon-playbook"] || !ids["high-noise"] || ids["forbidden-ai"] {
		t.Fatalf("executor playbook list ids = %v", ids)
	}
	// Recon role only gets low-noise non-mutating steps: upload playbook filtered out.
	recon, _ := newTestServer(t, f, roles.Recon)
	rsc, isErr := callTool(t, recon, "list_playbooks", map[string]any{})
	if isErr {
		t.Fatalf("recon list_playbooks failed: %v", rsc)
	}
	rIDs := map[string]bool{}
	for _, raw := range rsc["playbooks"].([]any) {
		rIDs[raw.(map[string]any)["playbook_id"].(string)] = true
	}
	if !rIDs["recon-playbook"] || rIDs["high-noise"] || rIDs["forbidden-ai"] {
		t.Fatalf("recon playbook list ids = %v", rIDs)
	}

	// propose_playbook resolves the synthetic session token back to the raw id
	// before calling RunPlaybook and redacts the returned session id.
	syn, err := execRed.ProjectSession("raw-session-1")
	if err != nil {
		t.Fatal(err)
	}
	if syn == "raw-session-1" {
		t.Fatal("projected session token did not change")
	}
	runView, isErr := callTool(t, execSrv, "propose_playbook", map[string]any{
		"playbook_id": "recon-playbook", "session": syn,
	})
	if isErr {
		t.Fatalf("propose_playbook failed: %v", runView)
	}
	f.mu.Lock()
	if len(f.runCalls) != 1 || f.runCalls[0].GetSessionId() != "raw-session-1" || f.runCalls[0].GetPlaybookId() != "recon-playbook" {
		f.mu.Unlock()
		t.Fatalf("RunPlaybook calls = %+v", f.runCalls)
	}
	f.mu.Unlock()
	if runView["session_ref"] == "raw-session-1" || runView["actor_kind"] != "AI_AGENT" {
		t.Fatalf("run view = %v", runView)
	}
	results, _ := runView["results"].([]any)
	if len(results) != 2 || results[0].(map[string]any)["ticket_id"] != "ticket-who" {
		t.Fatalf("run results = %v", runView["results"])
	}

	// AI-disallowed playbook cannot be proposed even if the id is known.
	if _, isErr := callTool(t, execSrv, "propose_playbook", map[string]any{
		"playbook_id": "forbidden-ai", "session": syn,
	}); !isErr {
		t.Fatal("propose_playbook accepted AI-disallowed playbook")
	}
	// Unknown extra node params are rejected before any RPC.
	before := len(f.runCalls)
	if _, isErr := callTool(t, execSrv, "propose_playbook", map[string]any{
		"playbook_id": "recon-playbook", "session": syn, "params": map[string]any{"no-such-node": map[string]any{}},
	}); !isErr {
		t.Fatal("propose_playbook accepted unknown node params")
	}
	if len(f.runCalls) != before {
		t.Fatal("rejected propose still called RunPlaybook")
	}
}
