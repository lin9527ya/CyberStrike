package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/pki"
	"github.com/cyberstrike/cyberstrike/internal/task"
	"github.com/cyberstrike/cyberstrike/internal/worldmodel"
)

func newM10PlaybookEnv(t *testing.T) (*webTestEnv, *ControlServer, string, string, context.Context) {
	t.Helper()
	env := newWebTestEnv(t)
	ctx := context.Background()
	world := worldmodel.New(env.app.store)
	env.app.world = world
	env.app.tasks = task.New(env.app.store, world, nil)
	env.web.control = NewControlServer(env.app)
	ctrl := env.web.control

	now := time.Now().UTC().UnixMilli()
	if _, err := env.app.store.DB().ExecContext(ctx, `
INSERT INTO listeners (listener_id, name, kind, url, vrf_id, allowed_cidrs_json, status, created_at, updated_at)
VALUES ('listener-m10', 'lab', 'HTTP', 'http://127.0.0.1:8080', 'vrf-1', '["127.0.0.0/8"]', 'ACTIVE', ?, ?)`, now, now); err != nil {
		t.Fatalf("insert listener: %v", err)
	}
	sid, err := world.RegisterCheckin(ctx, worldmodel.CheckinInput{
		TraceID: "tr-m10", ListenerID: "listener-m10", VRFID: "vrf-1", ImplantUUID: "imp-m10",
		Report: &pb.CheckinReport{
			ImplantUuid: "imp-m10", Hostname: "lab-m10", OsFamily: "linux", OsBuild: "6.12",
			Arch: "amd64", Username: "op", Uid: 1000, MachineId: "m-m10",
			SleepSec: 1, JitterPct: 10, IpAddresses: []string{"127.0.0.1"},
		},
		Now: time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("checkin: %v", err)
	}
	token, _ := env.app.tokens.Issue("m10-op", time.Hour)
	authCtx := metadata.NewIncomingContext(context.Background(), metadata.Pairs("authorization", "Bearer "+token))
	return env, ctrl, sid, token, authCtx
}

func TestM10PlaybookGovernanceCRUDAndRunLedger(t *testing.T) {
	env, ctrl, sid, _, ctx := newM10PlaybookEnv(t)

	list, err := ctrl.ListPlaybooks(ctx, &pb.ListPlaybooksRequest{})
	if err != nil {
		t.Fatalf("ListPlaybooks: %v", err)
	}
	if len(list.GetPlaybooks()) < 3 {
		t.Fatalf("playbooks = %d, want >= 3", len(list.GetPlaybooks()))
	}
	for _, def := range list.GetPlaybooks() {
		if !def.GetBuiltin() {
			t.Errorf("builtin playbook %s not marked builtin", def.GetId())
		}
	}

	// Custom playbook with a strict template and required helper param.
	custom := &pb.Playbook{
		Id: "custom-read", Name: "自定义读文件", ErrorPolicy: "stop_on_error",
		Nodes: []*pb.PlaybookNode{{
			Id: "read", CapabilityId: "linux.cat", Label: "读取",
			ParamsJson: `{"path":"{{params.target_path}}"}`, RequiresParams: []string{"target_path"},
		}},
	}
	up, err := ctrl.UpsertPlaybook(ctx, &pb.UpsertPlaybookRequest{Playbook: custom})
	if err != nil {
		t.Fatalf("UpsertPlaybook: %v", err)
	}
	if up.GetPlaybook().GetBuiltin() || up.GetPlaybook().GetUpdatedAt() == 0 {
		t.Fatalf("saved custom = %+v", up.GetPlaybook())
	}
	got, err := ctrl.GetPlaybook(ctx, &pb.GetPlaybookRequest{PlaybookId: "custom-read"})
	if err != nil || got.GetPlaybook().GetName() != "自定义读文件" {
		t.Fatalf("GetPlaybook = %+v err=%v", got, err)
	}
	// Invalid template reference is rejected before persistence.
	badTemplate := &pb.Playbook{Id: "bad-tpl", Nodes: []*pb.PlaybookNode{{
		Id: "read", CapabilityId: "linux.cat", ParamsJson: `{"path":"{{env.HOME}}"}`, RequiresParams: []string{"x"},
	}}}
	if _, err := ctrl.UpsertPlaybook(ctx, &pb.UpsertPlaybookRequest{Playbook: badTemplate}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("bad template Upsert code=%v err=%v, want InvalidArgument", status.Code(err), err)
	}
	// Built-ins are immutable.
	if _, err := ctrl.UpsertPlaybook(ctx, &pb.UpsertPlaybookRequest{Playbook: &pb.Playbook{
		Id: "recon-5", Nodes: []*pb.PlaybookNode{{Id: "w", CapabilityId: "linux.whoami"}},
	}}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("overwrite builtin code=%v err=%v", status.Code(err), err)
	}
	if _, err := ctrl.DeletePlaybook(ctx, &pb.DeletePlaybookRequest{PlaybookId: "recon-5"}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("delete builtin code=%v err=%v", status.Code(err), err)
	}

	// Run recon-5 through the governed pipeline: 5 tasks share one trace, a
	// persistent run row plus audit/outbox entries are written.
	runResp, err := ctrl.RunPlaybook(ctx, &pb.RunPlaybookRequest{PlaybookId: "recon-5", SessionId: sid})
	if err != nil {
		t.Fatalf("RunPlaybook recon-5: %v", err)
	}
	run := runResp.GetRun()
	if run.GetRunId() == "" || run.GetTraceId() == "" || run.GetSubmitted() != 5 || run.GetFailed() != 0 || run.GetSkipped() != 0 {
		t.Fatalf("run = %+v", run)
	}
	if run.GetActorKind() != "HUMAN" || run.GetActorId() != "m10-op" || len(run.GetResults()) != 5 {
		t.Fatalf("run actor/results = %+v", run)
	}
	var traceTasks, queuedTasks int
	if err := env.app.store.DB().QueryRowContext(ctx, `
SELECT COUNT(1), SUM(CASE WHEN state = 'QUEUED' THEN 1 ELSE 0 END) FROM tasks WHERE trace_id = ? AND session_id = ?`,
		run.GetTraceId(), sid).Scan(&traceTasks, &queuedTasks); err != nil {
		t.Fatal(err)
	}
	if traceTasks != 5 || queuedTasks != 5 {
		t.Fatalf("trace tasks=%d queued=%d, want 5/5", traceTasks, queuedTasks)
	}
	var runRows, auditRuns, auditSteps, outboxRuns, outboxSteps int
	db := env.app.store.DB()
	if err := db.QueryRowContext(ctx, `SELECT COUNT(1) FROM playbook_runs WHERE run_id = ? AND trace_id = ? AND actor_kind = 'HUMAN'`, run.GetRunId(), run.GetTraceId()).Scan(&runRows); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `SELECT COUNT(1) FROM audit_ledger WHERE action = 'playbook.run' AND trace_id = ?`, run.GetTraceId()).Scan(&auditRuns); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `SELECT COUNT(1) FROM audit_ledger WHERE action = 'playbook.step.submitted' AND trace_id = ?`, run.GetTraceId()).Scan(&auditSteps); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `SELECT COUNT(1) FROM outbox WHERE topic = 'playbook.run' AND trace_id = ?`, run.GetTraceId()).Scan(&outboxRuns); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `SELECT COUNT(1) FROM outbox WHERE topic = 'playbook.step.submitted' AND trace_id = ?`, run.GetTraceId()).Scan(&outboxSteps); err != nil {
		t.Fatal(err)
	}
	if runRows != 1 || auditRuns != 1 || auditSteps != 5 || outboxRuns != 1 || outboxSteps != 5 {
		t.Fatalf("ledger rows run=%d auditRun=%d auditSteps=%d outboxRun=%d outboxSteps=%d",
			runRows, auditRuns, auditSteps, outboxRuns, outboxSteps)
	}
	runsResp, err := ctrl.ListPlaybookRuns(ctx, &pb.ListPlaybookRunsRequest{PlaybookId: "recon-5", SessionId: sid, Limit: 10})
	if err != nil || len(runsResp.GetRuns()) != 1 || runsResp.GetRuns()[0].GetRunId() != run.GetRunId() {
		t.Fatalf("ListPlaybookRuns = %+v err=%v", runsResp, err)
	}

	// Template helper param is consumed; task receives only the resolved path.
	customRun, err := ctrl.RunPlaybook(ctx, &pb.RunPlaybookRequest{
		PlaybookId: "custom-read", SessionId: sid,
		ParamsJson: map[string]string{"read": `{"target_path":"/etc/hosts"}`},
	})
	if err != nil {
		t.Fatalf("RunPlaybook custom-read: %v", err)
	}
	if customRun.GetRun().GetSubmitted() != 1 || customRun.GetRun().GetFailed() != 0 {
		t.Fatalf("custom run = %+v", customRun.GetRun())
	}
	var paramsRaw []byte
	if err := db.QueryRowContext(ctx, `SELECT params_blob FROM tasks WHERE trace_id = ? ORDER BY created_at DESC LIMIT 1`,
		customRun.GetRun().GetTraceId()).Scan(&paramsRaw); err != nil {
		t.Fatal(err)
	}
	var taskParams map[string]any
	if err := json.Unmarshal(paramsRaw, &taskParams); err != nil {
		t.Fatal(err)
	}
	if taskParams["path"] != "/etc/hosts" || len(taskParams) != 1 {
		t.Fatalf("resolved task params = %v, want only path=/etc/hosts", taskParams)
	}
	// Missing required helper param fails before any task is created.
	before := countTasksForSession(t, db, sid)
	if _, err := ctrl.RunPlaybook(ctx, &pb.RunPlaybookRequest{PlaybookId: "port-probe", SessionId: sid}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("missing param code=%v err=%v, want InvalidArgument", status.Code(err), err)
	}
	if after := countTasksForSession(t, db, sid); after != before {
		t.Fatalf("missing-param run created tasks: before=%d after=%d", before, after)
	}
	if _, err := ctrl.RunPlaybook(ctx, &pb.RunPlaybookRequest{PlaybookId: "no-such", SessionId: sid}); status.Code(err) != codes.NotFound {
		t.Fatalf("missing playbook code=%v", status.Code(err))
	}

	// Delete custom playbook removes it from the visible catalog.
	if _, err := ctrl.DeletePlaybook(ctx, &pb.DeletePlaybookRequest{PlaybookId: "custom-read"}); err != nil {
		t.Fatalf("DeletePlaybook: %v", err)
	}
	if _, err := ctrl.GetPlaybook(ctx, &pb.GetPlaybookRequest{PlaybookId: "custom-read"}); status.Code(err) != codes.NotFound {
		t.Fatalf("deleted playbook Get code=%v", status.Code(err))
	}
}

func countTasksForSession(t *testing.T, db *sql.DB, sid string) int {
	t.Helper()
	var n int
	if err := db.QueryRow(`SELECT COUNT(1) FROM tasks WHERE session_id = ?`, sid).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestM10PlaybookMCPRoleGatesAndAIActor(t *testing.T) {
	// Role matrix: MCP may list/run governed playbooks only; management is
	// operator-only and other non-operator roles stay deny-by-default.
	prefix := controlServicePrefix
	if !controlRoleAllowed(pki.RoleMCP, prefix+"ListPlaybooks") || !controlRoleAllowed(pki.RoleMCP, prefix+"RunPlaybook") {
		t.Fatal("MCP role should be allowed ListPlaybooks/RunPlaybook")
	}
	for _, method := range []string{"UpsertPlaybook", "DeletePlaybook", "ListPlaybookRuns"} {
		if controlRoleAllowed(pki.RoleMCP, prefix+method) {
			t.Errorf("MCP role unexpectedly allowed %s", method)
		}
	}
	for _, role := range []string{pki.RoleAI, pki.RoleBuilder, pki.RoleAnalyzer} {
		if controlRoleAllowed(role, prefix+"RunPlaybook") || controlRoleAllowed(role, prefix+"ListPlaybooks") {
			t.Errorf("role %s unexpectedly allowed playbook RPCs", role)
		}
	}
	if !controlRoleAllowed(pki.RoleOperator, prefix+"UpsertPlaybook") {
		t.Fatal("operator should be allowed all playbook RPCs")
	}

	env, ctrl, sid, _, _ := newM10PlaybookEnv(t)
	ctx := context.Background()
	// Register a custom high-noise capability playbook (operator only).
	if _, err := ctrl.UpsertPlaybook(operatorCtx(ctx, env), &pb.UpsertPlaybookRequest{Playbook: &pb.Playbook{
		Id: "high-noise-upload", Nodes: []*pb.PlaybookNode{{
			Id: "up", CapabilityId: "linux.cred_collect", ParamsJson: `{"path":"/etc/shadow"}`,
		}},
	}}); err != nil {
		t.Fatalf("Upsert high-noise playbook: %v", err)
	}
	mcpCtx := context.WithValue(operatorCtx(ctx, env), controlPrincipalKey{}, controlPrincipal{Role: pki.RoleMCP, CommonName: "mcp-agent"})
	resp, err := ctrl.RunPlaybook(mcpCtx, &pb.RunPlaybookRequest{PlaybookId: "high-noise-upload", SessionId: sid})
	if err != nil {
		t.Fatalf("RunPlaybook as MCP: %v", err)
	}
	run := resp.GetRun()
	if run.GetActorKind() != "AI_AGENT" || run.GetActorId() != "mcp-agent" {
		t.Fatalf("MCP run actor = %s/%s, want AI_AGENT/mcp-agent", run.GetActorKind(), run.GetActorId())
	}
	if len(run.GetResults()) != 1 || run.GetResults()[0].GetState() != "TASK_STATE_REJECTED_POLICY" {
		t.Fatalf("MCP high-noise node result = %+v, want REJECTED_POLICY", run.GetResults())
	}
	var state, actorKind, errorDetail string
	if err := env.app.store.DB().QueryRowContext(ctx, `
SELECT state, actor_kind, error_detail FROM tasks WHERE trace_id = ?`, run.GetTraceId()).Scan(&state, &actorKind, &errorDetail); err != nil {
		t.Fatal(err)
	}
	if state != "REJECTED_POLICY" || actorKind != "AI_AGENT" || !strings.Contains(strings.ToLower(errorDetail), "ai") {
		t.Fatalf("task state=%q actor_kind=%q error=%q, want AI rejection", state, actorKind, errorDetail)
	}
	var runActor string
	if err := env.app.store.DB().QueryRowContext(ctx, `SELECT actor_kind FROM playbook_runs WHERE run_id = ?`, run.GetRunId()).Scan(&runActor); err != nil {
		t.Fatal(err)
	}
	if runActor != "AI_AGENT" {
		t.Fatalf("recorded playbook_runs actor_kind = %q, want AI_AGENT", runActor)
	}
	// Manual path is unaffected: same playbook as human lands in HITL approval.
	humanResp, err := ctrl.RunPlaybook(operatorCtx(ctx, env), &pb.RunPlaybookRequest{PlaybookId: "high-noise-upload", SessionId: sid})
	if err != nil {
		t.Fatalf("RunPlaybook as human: %v", err)
	}
	if humanResp.GetRun().GetResults()[0].GetState() != "TASK_STATE_PENDING_APPROVAL" {
		t.Fatalf("human high-noise node state = %s, want PENDING_APPROVAL", humanResp.GetRun().GetResults()[0].GetState())
	}
}

func operatorCtx(ctx context.Context, env *webTestEnv) context.Context {
	token, _ := env.app.tokens.Issue("m10-op", time.Hour)
	return metadata.NewIncomingContext(ctx, metadata.Pairs("authorization", "Bearer "+token))
}
