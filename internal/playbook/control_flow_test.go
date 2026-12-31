package playbook

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cyberstrike/cyberstrike/internal/store"
)

func submitRecorder(order *[]string, failNode string) SubmitFunc {
	return func(_ context.Context, req SubmitRequest) (SubmitResponse, error) {
		*order = append(*order, req.NodeID)
		if req.NodeID == failNode {
			return SubmitResponse{}, errors.New("policy hard deny")
		}
		return SubmitResponse{TaskID: "tsk-" + req.NodeID, State: "TASK_STATE_QUEUED"}, nil
	}
}

func TestExecuteConditionBranchTrueAndFalse(t *testing.T) {
	pb := Playbook{
		ID: "cond-branch", ErrorPolicy: PolicyContinueOnError,
		Nodes: []Node{
			{ID: "first", CapabilityID: "linux.whoami"},
			{ID: "branch", Kind: NodeKindCondition, Condition: `params.mode == "full"`, RequiresParam: []string{"mode"}},
			{ID: "full", CapabilityID: "linux.hostname"},
			{ID: "quick", CapabilityID: "linux.sysinfo"},
		},
		Edges: []Edge{
			{From: "first", To: "branch"},
			{From: "branch", To: "full", When: EdgeWhenTrue},
			{From: "branch", To: "quick", When: EdgeWhenFalse},
		},
	}
	if err := Validate(pb); err != nil {
		t.Fatalf("Validate branch: %v", err)
	}

	var order []string
	res, err := Execute(context.Background(), pb, "sess-1", map[string]map[string]any{
		"branch": {"mode": "full"},
	}, submitRecorder(&order, ""))
	if err != nil {
		t.Fatalf("Execute full: %v", err)
	}
	if res.Submitted != 2 || res.Completed != 1 || res.Failed != 0 || res.Skipped != 1 {
		t.Fatalf("full result = %+v", res)
	}
	if strings.Join(order, ",") != "first,full" {
		t.Fatalf("full submitted order = %v", order)
	}
	if res.Order[0] != "first" || res.Order[1] != "branch" || res.Order[2] != "full" || res.Order[3] != "quick" {
		t.Fatalf("topo order = %v", res.Order)
	}
	if res.Results[1].Status != "completed" || res.Results[1].State != "true" || res.Results[1].Kind != NodeKindCondition {
		t.Fatalf("branch result = %+v", res.Results[1])
	}
	if res.Results[3].Status != "skipped" || res.Results[3].Error != "no matching incoming branch condition" {
		t.Fatalf("quick result = %+v", res.Results[3])
	}

	order = nil
	res, err = Execute(context.Background(), pb, "sess-1", map[string]map[string]any{
		"branch": {"mode": "quick"},
	}, submitRecorder(&order, ""))
	if err != nil {
		t.Fatalf("Execute quick: %v", err)
	}
	if res.Submitted != 2 || res.Completed != 1 || res.Failed != 0 || res.Skipped != 1 {
		t.Fatalf("quick result = %+v", res)
	}
	if strings.Join(order, ",") != "first,quick" {
		t.Fatalf("quick submitted order = %v", order)
	}
	if res.Results[1].State != "false" || res.Results[2].Status != "skipped" ||
		res.Results[3].Status != "submitted" || res.Results[3].TaskID != "tsk-quick" {
		t.Fatalf("quick results = %+v", res.Results)
	}

	// Condition defaults merge with runtime params and can use uppercase kind
	// / edge labels (canonicalized during validation).
	pbUpper := Playbook{
		ID: "cond-default", Nodes: []Node{
			{ID: "branch", Kind: "CONDITION", Condition: `params.mode == "default"`, Params: map[string]any{"mode": "default"}},
			{ID: "hit", CapabilityID: "linux.whoami"},
		},
		Edges: []Edge{{From: "branch", To: "hit", When: "TRUE"}},
	}
	var upperOrder []string
	res, err = Execute(context.Background(), pbUpper, "sess-1", nil, submitRecorder(&upperOrder, ""))
	if err != nil || res.Submitted != 1 || res.Completed != 1 || res.Failed != 0 ||
		strings.Join(upperOrder, ",") != "hit" {
		t.Fatalf("upper/default condition res=%+v err=%v order=%v", res, err, upperOrder)
	}
}

func TestExecuteConditionOnUpstreamState(t *testing.T) {
	pb := Playbook{
		ID: "cond-state",
		Nodes: []Node{
			{ID: "first", CapabilityID: "linux.whoami"},
			{ID: "branch", Kind: NodeKindCondition, Condition: `steps.first.state == TASK_STATE_COMMITTED`},
			{ID: "yes", CapabilityID: "linux.hostname"},
			{ID: "no", CapabilityID: "linux.sysinfo"},
		},
		Edges: []Edge{
			{From: "first", To: "branch"},
			{From: "branch", To: "yes", When: EdgeWhenTrue},
			{From: "branch", To: "no", When: EdgeWhenFalse},
		},
	}
	if err := Validate(pb); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	// Without dependency waiting the initial QUEUED state does not match
	// COMMITTED, so the false branch runs.
	var order []string
	res, err := Execute(context.Background(), pb, "sess-1", nil, submitRecorder(&order, ""))
	if err != nil || res.Submitted != 2 || strings.Join(order, ",") != "first,no" || res.Results[1].State != "false" {
		t.Fatalf("without wait res=%+v err=%v order=%v", res, err, order)
	}
	// With dependency waiting the upstream terminal COMMITTED state routes to
	// the true branch.
	order = nil
	res, err = Execute(context.Background(), pb, "sess-1", nil, submitRecorder(&order, ""),
		WithDependencyWait(func(_ context.Context, taskID string) (string, error) {
			if taskID == "tsk-first" {
				return "TASK_STATE_COMMITTED", nil
			}
			return "TASK_STATE_QUEUED", nil
		}, 5*time.Millisecond, time.Second))
	if err != nil || res.Submitted != 2 || strings.Join(order, ",") != "first,yes" || res.Results[1].State != "true" {
		t.Fatalf("with wait res=%+v err=%v order=%v", res, err, order)
	}
	if res.Results[0].State != "TASK_STATE_COMMITTED" || res.Results[3].Status != "skipped" {
		t.Fatalf("with wait results=%+v", res.Results)
	}
}

func TestExecuteFailureBranchAndJoin(t *testing.T) {
	pb := Playbook{
		ID: "failure-branch", ErrorPolicy: PolicyContinueOnError,
		Nodes: []Node{
			{ID: "a", CapabilityID: "linux.whoami"},
			{ID: "b", CapabilityID: "linux.hostname"},
			{ID: "cleanup", CapabilityID: "linux.sysinfo"},
			{ID: "done", CapabilityID: "linux.ps"},
		},
		Edges: []Edge{
			{From: "a", To: "b"},
			{From: "a", To: "cleanup", When: EdgeWhenFailure},
			{From: "b", To: "done", When: EdgeWhenSuccess},
			{From: "cleanup", To: "done", When: EdgeWhenSuccess},
		},
	}
	if err := Validate(pb); err != nil {
		t.Fatalf("Validate failure branch: %v", err)
	}
	var order []string
	res, err := Execute(context.Background(), pb, "sess-1", nil, submitRecorder(&order, ""))
	if err != nil {
		t.Fatalf("Execute success path: %v", err)
	}
	if res.Submitted != 3 || res.Failed != 0 || res.Skipped != 1 || strings.Join(order, ",") != "a,b,done" {
		t.Fatalf("success path res=%+v order=%v", res, order)
	}
	if res.Results[2].Status != "skipped" || res.Results[2].Error != "no matching incoming branch condition" {
		t.Fatalf("cleanup should be skipped on success: %+v", res.Results[2])
	}

	order = nil
	res, err = Execute(context.Background(), pb, "sess-1", nil, submitRecorder(&order, "a"))
	if err != nil {
		t.Fatalf("Execute failure path: %v", err)
	}
	if res.Failed != 1 || res.Submitted != 2 || res.Skipped != 1 {
		t.Fatalf("failure path res=%+v", res)
	}
	if strings.Join(order, ",") != "a,cleanup,done" {
		t.Fatalf("failure attempt order = %v, want a,cleanup,done", order)
	}
	if res.Results[0].Status != "failed" || res.Results[0].Error != "policy hard deny" {
		t.Fatalf("a result = %+v", res.Results[0])
	}
	if res.Results[1].Status != "skipped" || !strings.Contains(res.Results[1].Error, "upstream a: policy hard deny") {
		t.Fatalf("b should skip after default-edge failure: %+v", res.Results[1])
	}
	if res.Results[2].Status != "submitted" || res.Results[3].Status != "submitted" {
		t.Fatalf("cleanup/done results = %+v", res.Results[2:])
	}

	// Terminal FAILED state observed through dependency waiting also triggers
	// the failure edge; the successful edge from b stays inactive.
	order = nil
	res, err = Execute(context.Background(), pb, "sess-1", nil, submitRecorder(&order, ""),
		WithDependencyWait(func(_ context.Context, taskID string) (string, error) {
			if taskID == "tsk-a" {
				return "TASK_STATE_FAILED", nil
			}
			return "TASK_STATE_COMMITTED", nil
		}, 5*time.Millisecond, time.Second))
	if err != nil {
		t.Fatalf("Execute terminal failure path: %v", err)
	}
	if strings.Join(order, ",") != "a,cleanup,done" {
		t.Fatalf("terminal failure attempt order = %v, want a,cleanup,done", order)
	}
	if res.Results[0].State != "TASK_STATE_FAILED" || res.Results[1].Status != "skipped" ||
		res.Results[2].Status != "submitted" || res.Results[3].Status != "submitted" {
		t.Fatalf("terminal failure results = %+v", res.Results)
	}
}

func TestExecuteDelayAndCancellation(t *testing.T) {
	pb := Playbook{
		ID: "delay-flow",
		Nodes: []Node{
			{ID: "wait", Kind: NodeKindDelay, DelayMs: 40},
			{ID: "after", CapabilityID: "linux.whoami"},
		},
		Edges: []Edge{{From: "wait", To: "after"}},
	}
	if err := Validate(pb); err != nil {
		t.Fatalf("Validate delay: %v", err)
	}
	var order []string
	start := time.Now()
	res, err := Execute(context.Background(), pb, "sess-1", nil, submitRecorder(&order, ""))
	elapsed := time.Since(start)
	if err != nil || res.Completed != 1 || res.Submitted != 1 || res.Failed != 0 || res.Skipped != 0 {
		t.Fatalf("delay res=%+v err=%v", res, err)
	}
	if elapsed < 30*time.Millisecond {
		t.Fatalf("delay elapsed=%s, want >=30ms", elapsed)
	}
	if res.Results[0].Status != "completed" || res.Results[0].State != "completed" || res.Results[0].Kind != NodeKindDelay {
		t.Fatalf("delay result = %+v", res.Results[0])
	}
	if strings.Join(order, ",") != "after" {
		t.Fatalf("submitted after delay = %v", order)
	}

	// Pre-canceled context fails the delay node; default downstream edge
	// propagates the failure unless the node is optional.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	order = nil
	res, err = Execute(ctx, pb, "sess-1", nil, submitRecorder(&order, ""))
	if err != nil {
		t.Fatalf("Execute canceled delay: %v", err)
	}
	if res.Failed != 1 || res.Skipped != 1 || res.Submitted != 0 || res.Completed != 0 || len(order) != 0 {
		t.Fatalf("canceled delay res=%+v order=%v", res, order)
	}
	if res.Results[0].Status != "failed" || !strings.Contains(res.Results[0].Error, "delay canceled") {
		t.Fatalf("canceled delay result = %+v", res.Results[0])
	}
	if res.Results[1].Status != "skipped" || !strings.Contains(res.Results[1].Error, "upstream wait: delay canceled") {
		t.Fatalf("after skipped result = %+v", res.Results[1])
	}

	// Cancel during a longer wait returns promptly.
	longPB := Playbook{
		ID: "delay-long", Nodes: []Node{{ID: "wait", Kind: NodeKindDelay, DelayMs: 5000}},
	}
	ctx2, cancel2 := context.WithCancel(context.Background())
	go func() {
		time.Sleep(30 * time.Millisecond)
		cancel2()
	}()
	start = time.Now()
	res, err = Execute(ctx2, longPB, "sess-1", nil, submitRecorder(&order, ""))
	if err != nil || res.Failed != 1 || res.Completed != 0 {
		t.Fatalf("canceled long delay res=%+v err=%v", res, err)
	}
	if time.Since(start) > 500*time.Millisecond {
		t.Fatalf("canceled long delay took %s", time.Since(start))
	}
}

func TestValidateControlFlowNodesAndEdges(t *testing.T) {
	baseFlow := func() Playbook {
		return Playbook{
			ID: "flow",
			Nodes: []Node{
				{ID: "a", CapabilityID: "linux.whoami"},
				{ID: "cond", Kind: NodeKindCondition, Condition: `steps.a.state == QUEUED`},
				{ID: "yes", CapabilityID: "linux.hostname"},
				{ID: "no", CapabilityID: "linux.sysinfo"},
			},
			Edges: []Edge{
				{From: "a", To: "cond"},
				{From: "cond", To: "yes", When: EdgeWhenTrue},
				{From: "cond", To: "no", When: EdgeWhenFalse},
			},
		}
	}
	if err := Validate(baseFlow()); err != nil {
		t.Fatalf("base flow invalid: %v", err)
	}
	// JSON decode of the JSON tags round-trips...
	raw, err := json.Marshal(baseFlow())
	if err != nil {
		t.Fatal(err)
	}
	var decoded Playbook
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if err := Validate(decoded); err != nil {
		t.Fatalf("decoded flow invalid: %v", err)
	}

	bad := []struct {
		name string
		pb   Playbook
		sub  string
	}{
		{"condition-missing", Playbook{ID: "x", Nodes: []Node{{ID: "c", Kind: NodeKindCondition}, {ID: "t", CapabilityID: "linux.whoami"}}, Edges: []Edge{{From: "c", To: "t", When: EdgeWhenTrue}}}, "requires condition"},
		{"condition-with-cap", Playbook{ID: "x", Nodes: []Node{{ID: "c", Kind: NodeKindCondition, CapabilityID: "linux.whoami", Condition: "true"}, {ID: "t", CapabilityID: "linux.whoami"}}, Edges: []Edge{{From: "c", To: "t", When: EdgeWhenTrue}}}, "must not set capability_id"},
		{"condition-with-delay", Playbook{ID: "x", Nodes: []Node{{ID: "c", Kind: NodeKindCondition, Condition: "true", DelayMs: 5}, {ID: "t", CapabilityID: "linux.whoami"}}, Edges: []Edge{{From: "c", To: "t", When: EdgeWhenTrue}}}, "delay_ms"},
		{"condition-no-outgoing", Playbook{ID: "x", Nodes: []Node{{ID: "c", Kind: NodeKindCondition, Condition: "true"}}}, "requires at least one true/false outgoing edge"},
		{"condition-default-edge", Playbook{ID: "x", Nodes: []Node{{ID: "c", Kind: NodeKindCondition, Condition: "true"}, {ID: "t", CapabilityID: "linux.whoami"}}, Edges: []Edge{{From: "c", To: "t"}}}, "must use when=true or false"},
		{"condition-bad-expr", Playbook{ID: "x", Nodes: []Node{{ID: "c", Kind: NodeKindCondition, Condition: "params.x =="}, {ID: "t", CapabilityID: "linux.whoami"}}, Edges: []Edge{{From: "c", To: "t", When: EdgeWhenTrue}}}, "condition"},
		{"condition-unknown-ref", Playbook{ID: "x", Nodes: []Node{{ID: "c", Kind: NodeKindCondition, Condition: `steps.ghost.state == "a"`}, {ID: "t", CapabilityID: "linux.whoami"}}, Edges: []Edge{{From: "c", To: "t", When: EdgeWhenTrue}}}, "unknown node"},
		{"condition-self-ref", Playbook{ID: "x", Nodes: []Node{{ID: "c", Kind: NodeKindCondition, Condition: "steps.c.state == true"}, {ID: "t", CapabilityID: "linux.whoami"}}, Edges: []Edge{{From: "c", To: "t", When: EdgeWhenTrue}}}, "own node"},
		{"condition-downstream-ref", Playbook{ID: "x", Nodes: []Node{{ID: "c", Kind: NodeKindCondition, Condition: "steps.t.state == QUEUED"}, {ID: "t", CapabilityID: "linux.whoami"}}, Edges: []Edge{{From: "c", To: "t", When: EdgeWhenTrue}}}, "not an upstream dependency"},
		{"task-with-condition", Playbook{ID: "x", Nodes: []Node{{ID: "t", CapabilityID: "linux.whoami", Condition: "true"}}}, "only allowed on condition"},
		{"task-with-delay", Playbook{ID: "x", Nodes: []Node{{ID: "t", CapabilityID: "linux.whoami", DelayMs: 20}}}, "delay_ms"},
		{"delay-zero", Playbook{ID: "x", Nodes: []Node{{ID: "d", Kind: NodeKindDelay, DelayMs: 0}}}, "delay_ms must be 1.."},
		{"delay-too-large", Playbook{ID: "x", Nodes: []Node{{ID: "d", Kind: NodeKindDelay, DelayMs: maxPlaybookDelayMs + 1}}}, "delay_ms must be 1.."},
		{"delay-sum-too-large", Playbook{ID: "x", Nodes: []Node{{ID: "d1", Kind: NodeKindDelay, DelayMs: 200000}, {ID: "d2", Kind: NodeKindDelay, DelayMs: 200000}}}, "total delay"},
		{"delay-with-cap", Playbook{ID: "x", Nodes: []Node{{ID: "d", Kind: NodeKindDelay, CapabilityID: "linux.whoami", DelayMs: 10}}}, "must not set capability_id"},
		{"delay-with-params", Playbook{ID: "x", Nodes: []Node{{ID: "d", Kind: NodeKindDelay, DelayMs: 10, RequiresParam: []string{"x"}}}}, "does not accept params"},
		{"delay-with-condition", Playbook{ID: "x", Nodes: []Node{{ID: "d", Kind: NodeKindDelay, DelayMs: 10, Condition: "true"}}}, "must not set condition"},
		{"unknown-kind", Playbook{ID: "x", Nodes: []Node{{ID: "t", Kind: "loop", CapabilityID: "linux.whoami"}}}, "unsupported node kind"},
		{"task-true-edge", Playbook{ID: "x", Nodes: []Node{{ID: "t", CapabilityID: "linux.whoami"}, {ID: "u", CapabilityID: "linux.hostname"}}, Edges: []Edge{{From: "t", To: "u", When: EdgeWhenTrue}}}, "cannot use when=true"},
		{"delayed-condition-false-edge", Playbook{ID: "x", Nodes: []Node{{ID: "d", Kind: NodeKindDelay, DelayMs: 5}, {ID: "u", CapabilityID: "linux.hostname"}}, Edges: []Edge{{From: "d", To: "u", When: EdgeWhenFalse}}}, "cannot use when=false"},
		{"invalid-when", Playbook{ID: "x", Nodes: []Node{{ID: "t", CapabilityID: "linux.whoami"}, {ID: "u", CapabilityID: "linux.hostname"}}, Edges: []Edge{{From: "t", To: "u", When: "maybe"}}}, "unsupported edge when"},
		{"mixed-incoming", Playbook{ID: "x", Nodes: []Node{
			{ID: "a", CapabilityID: "linux.whoami"},
			{ID: "b", CapabilityID: "linux.hostname"},
			{ID: "join", CapabilityID: "linux.sysinfo"},
		}, Edges: []Edge{{From: "a", To: "join"}, {From: "b", To: "join", When: EdgeWhenSuccess}}}, "mixes labeled and default incoming edges"},
	}
	for _, tc := range bad {
		err := Validate(tc.pb)
		if err == nil || !strings.Contains(err.Error(), tc.sub) {
			t.Errorf("%s: Validate err=%v, want substring %q", tc.name, err, tc.sub)
		}
	}

	// Condition params defaults can use upstream templates and runtime
	// required params are enforced by the server helper; validator accepts
	// the definition shape.
	tplCond := Playbook{
		ID: "cond-template",
		Nodes: []Node{
			{ID: "a", CapabilityID: "linux.whoami"},
			{ID: "c", Kind: NodeKindCondition, Condition: `params.target == steps.a.task_id`, Params: map[string]any{"target": "{{steps.a.task_id}}"}},
			{ID: "t", CapabilityID: "linux.hostname"},
		},
		Edges: []Edge{{From: "a", To: "c"}, {From: "c", To: "t", When: EdgeWhenTrue}},
	}
	if err := Validate(tplCond); err != nil {
		t.Fatalf("condition template defaults should validate: %v", err)
	}
	var condOrder []string
	res, err := Execute(context.Background(), tplCond, "sess-1", nil, submitRecorder(&condOrder, ""))
	if err != nil || res.Completed != 1 || res.Results[1].State != "true" || strings.Join(condOrder, ",") != "a,t" {
		t.Fatalf("condition template execution res=%+v err=%v order=%v", res, err, condOrder)
	}
}

func TestRepositoryPersistsControlFlowPlaybook(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(filepath.Join(t.TempDir(), "pb-flow.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := store.Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	st := store.New(db)
	t.Cleanup(func() { _ = st.Close() })
	repo, err := NewRepository(st)
	if err != nil {
		t.Fatal(err)
	}
	pb := Playbook{
		ID: "canonical-flow",
		Nodes: []Node{
			{ID: "seed", CapabilityID: "linux.whoami"},
			{ID: "cond", Kind: "CONDITION", Condition: `steps.seed.state == TASK_STATE_QUEUED`},
			{ID: "wait", Kind: "Delay", DelayMs: 15},
			{ID: "task", CapabilityID: "linux.hostname"},
		},
		Edges: []Edge{
			{From: "seed", To: "cond"},
			{From: "cond", To: "wait", When: "TRUE"},
			{From: "cond", To: "task", When: "FALSE"},
			{From: "wait", To: "task", When: "SUCCESS"},
		},
	}
	if _, err := repo.Upsert(ctx, pb, "HUMAN", "alice", "trace-flow"); err != nil {
		t.Fatalf("Upsert control flow: %v", err)
	}
	repo2, err := NewRepository(st)
	if err != nil {
		t.Fatalf("reload repository: %v", err)
	}
	got, ok := repo2.Lookup("canonical-flow")
	if !ok {
		t.Fatal("reloaded control-flow playbook missing")
	}
	if got.Nodes[1].Kind != NodeKindCondition || got.Nodes[2].Kind != NodeKindDelay || got.Nodes[2].DelayMs != 15 ||
		got.Edges[1].When != EdgeWhenTrue || got.Edges[2].When != EdgeWhenFalse || got.Edges[3].When != EdgeWhenSuccess {
		t.Fatalf("reloaded canonical fields = %+v", got)
	}
	var order []string
	res, err := Execute(ctx, got, "sess-1", nil, submitRecorder(&order, ""))
	if err != nil {
		t.Fatalf("execute reloaded flow: %v", err)
	}
	if res.Submitted != 2 || res.Completed != 2 || res.Failed != 0 || res.Skipped != 0 ||
		strings.Join(order, ",") != "seed,task" {
		t.Fatalf("reloaded flow res=%+v order=%v", res, order)
	}
	if err := repo2.RecordRun(ctx, &res, "HUMAN", "alice"); err != nil {
		t.Fatalf("RecordRun: %v", err)
	}
	runs, err := repo2.ListRuns(ctx, "canonical-flow", "sess-1", 10)
	if err != nil || len(runs) != 1 || runs[0].Completed != 2 || runs[0].Submitted != 2 {
		t.Fatalf("ListRuns = %+v err=%v", runs, err)
	}
}
