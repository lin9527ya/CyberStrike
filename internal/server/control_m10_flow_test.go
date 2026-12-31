package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

func TestM10PlaybookControlFlowPersistAndRun(t *testing.T) {
	env, ctrl, sid, token, ctx := newM10PlaybookEnv(t)

	def := &pb.Playbook{
		Id: "control-flow", Name: "控制流测试", ErrorPolicy: "continue_on_error",
		Nodes: []*pb.PlaybookNode{
			{Id: "whoami", CapabilityId: "linux.whoami", Label: "身份"},
			{Id: "pause", Kind: "delay", DelayMs: 15, Label: "等待"},
			{Id: "check", Kind: "condition", Condition: `params.mode == "full"`, RequiresParams: []string{"mode"}, Label: "模式判断"},
			{Id: "full", CapabilityId: "linux.hostname", Label: "完整"},
			{Id: "quick", CapabilityId: "linux.sysinfo", Label: "快速"},
		},
		Edges: []*pb.PlaybookEdge{
			{FromNode: "whoami", ToNode: "pause"},
			{FromNode: "pause", ToNode: "check"},
			{FromNode: "check", ToNode: "full", When: "true"},
			{FromNode: "check", ToNode: "quick", When: "false"},
		},
	}
	if _, err := ctrl.UpsertPlaybook(ctx, &pb.UpsertPlaybookRequest{Playbook: def}); err != nil {
		t.Fatalf("UpsertPlaybook control-flow: %v", err)
	}
	got, err := ctrl.GetPlaybook(ctx, &pb.GetPlaybookRequest{PlaybookId: "control-flow"})
	if err != nil {
		t.Fatalf("GetPlaybook: %v", err)
	}
	pbDef := got.GetPlaybook()
	if len(pbDef.GetNodes()) != 5 || len(pbDef.GetEdges()) != 4 {
		t.Fatalf("playbook = %+v", pbDef)
	}
	if pbDef.GetNodes()[1].GetKind() != "delay" || pbDef.GetNodes()[1].GetDelayMs() != 15 ||
		pbDef.GetNodes()[2].GetKind() != "condition" || pbDef.GetNodes()[2].GetCondition() != `params.mode == "full"` ||
		pbDef.GetEdges()[2].GetWhen() != "true" || pbDef.GetEdges()[3].GetWhen() != "false" {
		t.Fatalf("control-flow fields lost in proto mapping: %+v", pbDef)
	}

	// Invalid control-flow definitions are rejected before persistence.
	bad := []*pb.Playbook{
		{Id: "bad-cond-edge", Nodes: []*pb.PlaybookNode{
			{Id: "c", Kind: "condition", Condition: "true"},
			{Id: "t", CapabilityId: "linux.whoami"},
		}, Edges: []*pb.PlaybookEdge{{FromNode: "c", ToNode: "t"}}},
		{Id: "bad-delay", Nodes: []*pb.PlaybookNode{{Id: "d", Kind: "delay", DelayMs: 0}}},
		{Id: "bad-kind", Nodes: []*pb.PlaybookNode{{Id: "x", Kind: "loop", CapabilityId: "linux.whoami"}}},
	}
	for _, b := range bad {
		_, err := ctrl.UpsertPlaybook(ctx, &pb.UpsertPlaybookRequest{Playbook: b})
		mustStatus(t, err, codes.InvalidArgument, "")
	}

	runResp, err := ctrl.RunPlaybook(ctx, &pb.RunPlaybookRequest{
		PlaybookId: "control-flow", SessionId: sid,
		ParamsJson: map[string]string{"check": `{"mode":"full"}`},
	})
	if err != nil {
		t.Fatalf("RunPlaybook full: %v", err)
	}
	run := runResp.GetRun()
	if run.GetSubmitted() != 2 || run.GetCompleted() != 2 || run.GetFailed() != 0 || run.GetSkipped() != 1 {
		t.Fatalf("full run = %+v", run)
	}
	if strings.Join(run.GetOrder(), ",") != "whoami,pause,check,full,quick" {
		t.Fatalf("run order = %v", run.GetOrder())
	}
	byID := map[string]*pb.PlaybookNodeResult{}
	for _, nr := range run.GetResults() {
		byID[nr.GetNodeId()] = nr
	}
	if byID["pause"].GetStatus() != "completed" || byID["pause"].GetKind() != "delay" ||
		byID["check"].GetStatus() != "completed" || byID["check"].GetKind() != "condition" ||
		byID["check"].GetState() != "true" {
		t.Fatalf("control node results = pause:%+v check:%+v", byID["pause"], byID["check"])
	}
	if byID["full"].GetStatus() != "submitted" || byID["quick"].GetStatus() != "skipped" ||
		byID["quick"].GetError() != "no matching incoming branch condition" {
		t.Fatalf("branch results = full:%+v quick:%+v", byID["full"], byID["quick"])
	}
	// Two task results share the run trace; delay/condition submit no tasks.
	var taskCount int
	if err := env.app.store.DB().QueryRowContext(ctx, `SELECT COUNT(1) FROM tasks WHERE trace_id = ? AND session_id = ?`, run.GetTraceId(), sid).Scan(&taskCount); err != nil {
		t.Fatal(err)
	}
	if taskCount != 2 {
		t.Fatalf("tasks for run trace = %d, want 2", taskCount)
	}
	var completedSteps, skippedSteps int
	if err := env.app.store.DB().QueryRowContext(ctx, `SELECT COUNT(1) FROM outbox WHERE topic = 'playbook.step.completed' AND trace_id = ?`, run.GetTraceId()).Scan(&completedSteps); err != nil {
		t.Fatal(err)
	}
	if err := env.app.store.DB().QueryRowContext(ctx, `SELECT COUNT(1) FROM outbox WHERE topic = 'playbook.step.skipped' AND trace_id = ?`, run.GetTraceId()).Scan(&skippedSteps); err != nil {
		t.Fatal(err)
	}
	if completedSteps != 2 || skippedSteps != 1 {
		t.Fatalf("step outbox completed=%d skipped=%d, want 2/1", completedSteps, skippedSteps)
	}
	// Persisted ledger round-trips completed/kind fields.
	runs, err := ctrl.ListPlaybookRuns(ctx, &pb.ListPlaybookRunsRequest{PlaybookId: "control-flow", SessionId: sid, Limit: 10})
	if err != nil || len(runs.GetRuns()) != 1 {
		t.Fatalf("ListPlaybookRuns = %+v err=%v", runs, err)
	}
	persisted := runs.GetRuns()[0]
	if persisted.GetCompleted() != 2 || persisted.GetSkipped() != 1 || persisted.GetSubmitted() != 2 {
		t.Fatalf("persisted run = %+v", persisted)
	}
	var sawConditionKind bool
	for _, nr := range persisted.GetResults() {
		if nr.GetNodeId() == "check" && nr.GetKind() == "condition" {
			sawConditionKind = true
		}
	}
	if !sawConditionKind {
		t.Fatalf("persisted results lost kind: %+v", persisted.GetResults())
	}

	// Runtime params select the false branch; missing required mode is
	// rejected before any task submission.
	runResp, err = ctrl.RunPlaybook(ctx, &pb.RunPlaybookRequest{
		PlaybookId: "control-flow", SessionId: sid,
		ParamsJson: map[string]string{"check": `{"mode":"quick"}`},
	})
	if err != nil {
		t.Fatalf("RunPlaybook quick: %v", err)
	}
	if runResp.GetRun().GetSubmitted() != 2 || runResp.GetRun().GetCompleted() != 2 ||
		runResp.GetRun().GetSkipped() != 1 {
		// whoami + quick submitted; delay + check completed; full skipped.
		t.Fatalf("quick run = %+v", runResp.GetRun())
	}
	_, err = ctrl.RunPlaybook(ctx, &pb.RunPlaybookRequest{PlaybookId: "control-flow", SessionId: sid})
	mustStatus(t, err, codes.InvalidArgument, "")

	// Web GET exposes control-flow node/edge fields; Web POST returns the
	// internal run JSON including completed counts and kinds.
	handler := env.web.handler()
	req := httptest.NewRequest(http.MethodGet, "/api/web/playbook", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/web/playbook status=%d body=%s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, want := range []string{`"kind":"condition"`, `"condition":"params.mode == \"full\""`, `"kind":"delay"`, `"delayMs":15`, `"when":"true"`} {
		if !strings.Contains(body, want) {
			t.Fatalf("GET playbook body missing %s: %s", want, body)
		}
	}
	webReq := `{"playbookId":"control-flow","sessionId":"` + sid + `","params":{"check":{"mode":"full"}}}`
	req = httptest.NewRequest(http.MethodPost, "/api/web/playbook", strings.NewReader(webReq))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST control-flow status=%d body=%s", rec.Code, rec.Body.String())
	}
	var webResp struct {
		Run struct {
			Submitted int `json:"submitted"`
			Completed int `json:"completed"`
			Skipped   int `json:"skipped"`
			Results   []struct {
				NodeID string `json:"nodeId"`
				Kind   string `json:"kind"`
			} `json:"results"`
		} `json:"run"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &webResp); err != nil {
		t.Fatalf("decode web playbook response: %v body=%s", err, rec.Body.String())
	}
	if webResp.Run.Submitted != 2 || webResp.Run.Completed != 2 || webResp.Run.Skipped != 1 {
		t.Fatalf("web run = %+v", webResp.Run)
	}
}
