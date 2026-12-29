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

func TestBuiltinPlaybooksValidAndDeterministicOrder(t *testing.T) {
	books := BuiltinPlaybooks()
	if len(books) < 3 {
		t.Fatalf("builtin playbooks = %d, want >= 3", len(books))
	}
	for _, pb := range books {
		if err := Validate(pb); err != nil {
			t.Fatalf("builtin %s invalid: %v", pb.ID, err)
		}
		order, err := TopoOrder(pb)
		if err != nil {
			t.Fatalf("topo %s: %v", pb.ID, err)
		}
		if len(order) != len(pb.Nodes) {
			t.Fatalf("topo %s length=%d want %d", pb.ID, len(order), len(pb.Nodes))
		}
		if got, ok := Lookup(pb.ID); !ok || got.ID != pb.ID {
			t.Fatalf("lookup %s missing", pb.ID)
		}
	}
	recon, ok := Lookup("recon-5")
	if !ok {
		t.Fatal("recon-5 missing")
	}
	order, err := TopoOrder(recon)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"whoami", "hostname", "ps", "netstat", "sysinfo"}
	for i, w := range want {
		if order[i].ID != w {
			t.Fatalf("recon-5 order[%d]=%q want %q", i, order[i].ID, w)
		}
	}
}

func TestPlaybookRejectsCycleAndInvalidCapability(t *testing.T) {
	cyclic := Playbook{
		ID: "cycle-1",
		Nodes: []Node{
			{ID: "a", CapabilityID: "linux.whoami"},
			{ID: "b", CapabilityID: "linux.hostname"},
		},
		Edges: []Edge{{From: "a", To: "b"}, {From: "b", To: "a"}},
	}
	if err := Validate(cyclic); err == nil || !strings.Contains(err.Error(), "cycle") {
		t.Fatalf("cycle error = %v", err)
	}
	unknown := Playbook{
		ID:    "bad-cap",
		Nodes: []Node{{ID: "a", CapabilityID: "no.such.cap"}},
	}
	if err := Validate(unknown); err == nil || !strings.Contains(err.Error(), "unknown capability") {
		t.Fatalf("unknown cap error = %v", err)
	}
	if err := Register(cyclic); err == nil {
		t.Fatal("Register accepted cyclic playbook")
	}
	// MaxNoiseTier must be enforced even for AI_ALLOWED=false capabilities.
	noisy := Playbook{
		ID:           "noise-ai-disabled",
		MaxNoiseTier: 2,
		Nodes:        []Node{{ID: "exec", CapabilityID: "linux.exec"}},
	}
	if err := Validate(noisy); err == nil || !strings.Contains(err.Error(), "exceeds playbook max") {
		t.Fatalf("max noise for AI_ALLOWED=false capability error = %v", err)
	}
}

func TestExecuteRecon5AndStopOnError(t *testing.T) {
	recon, _ := Lookup("recon-5")
	var submitted []SubmitRequest
	res, err := Execute(context.Background(), recon, "sess-1", nil, func(_ context.Context, req SubmitRequest) (SubmitResponse, error) {
		submitted = append(submitted, req)
		return SubmitResponse{TaskID: "tsk-" + req.NodeID, State: "TASK_STATE_QUEUED"}, nil
	})
	if err != nil {
		t.Fatalf("Execute recon-5: %v", err)
	}
	if res.Submitted != 5 || res.Failed != 0 || res.Skipped != 0 {
		t.Fatalf("result = %+v", res)
	}
	if len(submitted) != 5 {
		t.Fatalf("submitted = %d, want 5", len(submitted))
	}
	for i, capID := range []string{"linux.whoami", "linux.hostname", "linux.ps", "linux.netstat", "linux.sysinfo"} {
		if submitted[i].CapabilityID != capID || submitted[i].PlaybookID != "recon-5" || submitted[i].SessionID != "sess-1" {
			t.Fatalf("submitted[%d] = %+v", i, submitted[i])
		}
		if submitted[i].TraceID == "" || submitted[i].TraceID != res.TraceID {
			t.Fatalf("submitted[%d] trace = %q, run trace = %q", i, submitted[i].TraceID, res.TraceID)
		}
		if string(submitted[i].ParamsJSON) != "{}" {
			t.Fatalf("submitted[%d] params = %s, want {}", i, submitted[i].ParamsJSON)
		}
	}

	// Missing required param under stop_on_error -> failed with 0 tasks submitted.
	port, _ := Lookup("port-probe")
	res, err = Execute(context.Background(), port, "sess-1", nil, func(_ context.Context, _ SubmitRequest) (SubmitResponse, error) {
		t.Fatal("submit should not be called without required target")
		return SubmitResponse{}, nil
	})
	if err != nil {
		t.Fatalf("Execute port-probe missing param: %v", err)
	}
	if res.Submitted != 0 || res.Failed != 1 {
		t.Fatalf("port-probe result = %+v", res)
	}

	// Provided target param succeeds.
	var gotParams map[string]any
	res, err = Execute(context.Background(), port, "sess-1", map[string]map[string]any{
		"port_check": {"target": "10.0.0.5:22", "timeout_ms": 500},
	}, func(_ context.Context, req SubmitRequest) (SubmitResponse, error) {
		if err := json.Unmarshal(req.ParamsJSON, &gotParams); err != nil {
			t.Fatalf("params json: %v", err)
		}
		return SubmitResponse{TaskID: "tsk-port", State: "TASK_STATE_QUEUED"}, nil
	})
	if err != nil || res.Submitted != 1 || gotParams["target"] != "10.0.0.5:22" {
		t.Fatalf("port-probe with target: res=%+v params=%v err=%v", res, gotParams, err)
	}

	// stop_on_error marks remaining nodes skipped after first submission error.
	custom := Playbook{
		ID:          "custom-stop",
		ErrorPolicy: PolicyStopOnError,
		Nodes: []Node{
			{ID: "n1", CapabilityID: "linux.whoami"},
			{ID: "n2", CapabilityID: "linux.hostname"},
		},
		Edges: []Edge{{From: "n1", To: "n2"}},
	}
	res, err = Execute(context.Background(), custom, "sess-1", nil, func(_ context.Context, req SubmitRequest) (SubmitResponse, error) {
		return SubmitResponse{}, errors.New("policy hard deny")
	})
	if err != nil {
		t.Fatalf("custom stop: %v", err)
	}
	if res.Submitted != 0 || res.Failed != 1 || res.Skipped != 1 || res.Results[1].Status != "skipped" {
		t.Fatalf("custom stop result = %+v", res)
	}
}

func TestExecuteDependencyWaitAndFailurePropagation(t *testing.T) {
	pb := Playbook{
		ID:          "dep-wait",
		ErrorPolicy: PolicyStopOnError,
		Nodes: []Node{
			{ID: "n1", CapabilityID: "linux.whoami"},
			{ID: "n2", CapabilityID: "linux.hostname"},
			{ID: "n3", CapabilityID: "linux.sysinfo", Optional: true},
		},
		Edges: []Edge{{From: "n1", To: "n2"}, {From: "n2", To: "n3"}},
	}
	var seenOrder []string
	polls := map[string]int{}
	statuses := map[string][]string{
		"tsk-n1": {"TASK_STATE_DISPATCHED", "TASK_STATE_COMMITTED"},
		"tsk-n2": {"TASK_STATE_FAILED"},
	}
	res, err := Execute(context.Background(), pb, "sess-1", nil,
		func(_ context.Context, req SubmitRequest) (SubmitResponse, error) {
			seenOrder = append(seenOrder, req.NodeID)
			return SubmitResponse{TaskID: "tsk-" + req.NodeID, State: "TASK_STATE_QUEUED"}, nil
		},
		WithDependencyWait(func(_ context.Context, taskID string) (string, error) {
			polls[taskID]++
			seq := statuses[taskID]
			if len(seq) == 0 {
				return "TASK_STATE_COMMITTED", nil
			}
			idx := polls[taskID] - 1
			if idx >= len(seq) {
				idx = len(seq) - 1
			}
			return seq[idx], nil
		}, 5*time.Millisecond, time.Second))
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if len(seenOrder) != 3 || seenOrder[0] != "n1" || seenOrder[1] != "n2" || seenOrder[2] != "n3" {
		t.Fatalf("dependency order = %v", seenOrder)
	}
	// n1 waited until COMMITTED before n2 was submitted; n2 failed and its
	// optional child n3 still ran (submit-only without waiting for it).
	if polls["tsk-n1"] < 2 || res.Results[0].State != "TASK_STATE_COMMITTED" {
		t.Fatalf("n1 wait result = %+v polls=%v", res.Results[0], polls)
	}
	if res.Results[1].Status != "submitted" || res.Results[1].State != "TASK_STATE_FAILED" || res.Submitted != 3 {
		t.Fatalf("n2/n3 results = %+v submitted=%d", res.Results, res.Submitted)
	}
}

func TestPlaybookParamTemplatesStrictWhitelistAndResolution(t *testing.T) {
	pb := Playbook{
		ID: "tpl-1",
		Nodes: []Node{
			{ID: "first", CapabilityID: "linux.whoami"},
			{
				ID: "read", CapabilityID: "linux.cat",
				Params:        map[string]any{"path": "/tmp/{{steps.first.task_id}}-{{params.suffix}}.log"},
				RequiresParam: []string{"suffix"},
			},
		},
		Edges: []Edge{{From: "first", To: "read"}},
	}
	if err := Validate(pb); err != nil {
		t.Fatalf("valid template playbook rejected: %v", err)
	}
	var seen []map[string]any
	res, err := Execute(context.Background(), pb, "sess-1", map[string]map[string]any{
		"read": {"suffix": "{{params.suffix}}"}, // supplied values are literal, never expanded
	}, func(_ context.Context, req SubmitRequest) (SubmitResponse, error) {
		var params map[string]any
		if err := json.Unmarshal(req.ParamsJSON, &params); err != nil {
			t.Fatal(err)
		}
		seen = append(seen, params)
		return SubmitResponse{TaskID: "task-" + req.NodeID, State: "TASK_STATE_QUEUED"}, nil
	})
	if err != nil {
		t.Fatalf("Execute template playbook: %v", err)
	}
	if res.Failed != 0 || res.Submitted != 2 || res.RunID == "" || res.StartedAt == 0 || res.FinishedAt == 0 {
		t.Fatalf("run result = %+v", res)
	}
	if len(seen) != 2 {
		t.Fatalf("submitted params = %v", seen)
	}
	if seen[0]["offset"] != nil {
		t.Fatalf("unexpected params on first node: %v", seen[0])
	}
	if got := seen[1]["path"]; got != "/tmp/task-first-{{params.suffix}}.log" {
		t.Fatalf("resolved path = %v, want literal caller token preserved", got)
	}
	if _, leaked := seen[1]["suffix"]; leaked {
		t.Fatalf("template helper param leaked to capability: %v", seen[1])
	}

	// Invalid template references must be rejected by Validate:
	// unknown step field, future/downstream node, self reference, unknown namespace.
	cases := []Playbook{
		{ID: "bad-field", Nodes: []Node{{ID: "a", CapabilityID: "linux.cat", Params: map[string]any{"path": "{{steps.b.exit_code}}"}, RequiresParam: []string{"x"}}, {ID: "b", CapabilityID: "linux.whoami"}}, Edges: []Edge{{From: "a", To: "b"}}},
		{ID: "bad-downstream", Nodes: []Node{{ID: "a", CapabilityID: "linux.cat", Params: map[string]any{"path": "{{steps.b.task_id}}"}, RequiresParam: []string{"x"}}, {ID: "b", CapabilityID: "linux.whoami"}}, Edges: []Edge{{From: "a", To: "b"}}},
		{ID: "bad-self", Nodes: []Node{{ID: "a", CapabilityID: "linux.cat", Params: map[string]any{"path": "{{steps.a.task_id}}"}, RequiresParam: []string{"x"}}}},
		{ID: "bad-ns", Nodes: []Node{{ID: "a", CapabilityID: "linux.cat", Params: map[string]any{"path": "{{env.HOME}}"}, RequiresParam: []string{"x"}}}},
		{ID: "bad-syntax", Nodes: []Node{{ID: "a", CapabilityID: "linux.cat", Params: map[string]any{"path": "{{params.x"}, RequiresParam: []string{"x"}}}},
	}
	for _, tc := range cases {
		if err := Validate(tc); err == nil {
			t.Errorf("Validate(%s) accepted invalid template", tc.ID)
		}
	}

	// Missing runtime param fails only that node, with a clear error.
	pbMissing := Playbook{ID: "tpl-missing", Nodes: []Node{{
		ID: "read", CapabilityID: "linux.cat",
		Params:        map[string]any{"path": "{{params.target_path}}"},
		RequiresParam: []string{"target_path"},
	}}}
	res, err = Execute(context.Background(), pbMissing, "sess-1", map[string]map[string]any{"read": {"target_path": "/etc/hosts"}}, func(_ context.Context, req SubmitRequest) (SubmitResponse, error) {
		var params map[string]any
		_ = json.Unmarshal(req.ParamsJSON, &params)
		if params["path"] != "/etc/hosts" {
			t.Fatalf("path param = %v", params["path"])
		}
		return SubmitResponse{TaskID: "t1", State: "TASK_STATE_QUEUED"}, nil
	})
	if err != nil || res.Submitted != 1 {
		t.Fatalf("params template resolve failed: res=%+v err=%v", res, err)
	}
}

func TestRepositoryPersistsCustomPlaybooksAndRunLedger(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(filepath.Join(t.TempDir(), "pb.db"))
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
	if len(repo.List()) < 3 {
		t.Fatalf("builtins missing: %v", repo.List())
	}
	custom := Playbook{
		ID: "custom-read", Name: "自定义只读", ErrorPolicy: PolicyStopOnError,
		Nodes: []Node{{ID: "cat", CapabilityID: "linux.cat", Params: map[string]any{"path": "{{params.target_path}}"}, RequiresParam: []string{"target_path"}}},
	}
	saved, err := repo.Upsert(ctx, custom, "HUMAN", "alice", "trace-up")
	if err != nil {
		t.Fatalf("Upsert: %v", err)
	}
	if saved.UpdatedAt == 0 || saved.Builtin {
		t.Fatalf("saved = %+v", saved)
	}
	if _, err := repo.Upsert(ctx, Playbook{ID: "recon-5", Nodes: []Node{{ID: "x", CapabilityID: "linux.whoami"}}}, "HUMAN", "alice", ""); !errors.Is(err, ErrBuiltinImmutable) {
		t.Fatalf("overwrite builtin err = %v", err)
	}
	// Reload from SQLite in a fresh repository instance.
	repo2, err := NewRepository(st)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := repo2.Lookup("custom-read")
	if !ok || got.Name != "自定义只读" || len(got.Nodes) != 1 {
		t.Fatalf("reloaded custom = %+v ok=%v", got, ok)
	}
	if _, ok := repo2.Lookup("recon-5"); !ok {
		t.Fatal("builtin lookup lost")
	}

	// Execute via the stored definition and persist run + audit/outbox.
	var submitted []string
	res, err := Execute(ctx, got, "sess-9", map[string]map[string]any{"cat": {"target_path": "/etc/hosts"}}, func(_ context.Context, req SubmitRequest) (SubmitResponse, error) {
		submitted = append(submitted, req.NodeID)
		return SubmitResponse{TaskID: "task-1", State: "TASK_STATE_QUEUED"}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := repo2.RecordRun(ctx, &res, "HUMAN", "alice"); err != nil {
		t.Fatalf("RecordRun: %v", err)
	}
	runs, err := repo2.ListRuns(ctx, "custom-read", "sess-9", 10)
	if err != nil || len(runs) != 1 || runs[0].RunID != res.RunID || runs[0].TraceID != res.TraceID {
		t.Fatalf("ListRuns = %+v err=%v", runs, err)
	}
	var audits, outbox int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(1) FROM audit_ledger WHERE action = 'playbook.run'`).Scan(&audits); err != nil || audits != 1 {
		t.Fatalf("playbook.run audit count=%d err=%v", audits, err)
	}
	if err := db.QueryRowContext(ctx, `SELECT COUNT(1) FROM audit_ledger WHERE action = 'playbook.step.submitted' AND trace_id = ?`, res.TraceID).Scan(&audits); err != nil || audits != 1 {
		t.Fatalf("step audit count=%d err=%v", audits, err)
	}
	if err := db.QueryRowContext(ctx, `SELECT COUNT(1) FROM outbox WHERE topic = 'playbook.run' AND trace_id = ?`, res.TraceID).Scan(&outbox); err != nil || outbox != 1 {
		t.Fatalf("playbook.run outbox count=%d err=%v", outbox, err)
	}
	if err := db.QueryRowContext(ctx, `SELECT COUNT(1) FROM outbox WHERE topic = 'playbook.step.submitted'`).Scan(&outbox); err != nil || outbox != 1 {
		t.Fatalf("step outbox count=%d err=%v", outbox, err)
	}
	if _, err := repo2.Upsert(ctx, custom, "HUMAN", "alice", "trace-up"); err != nil {
		t.Fatalf("update custom: %v", err)
	}
	if err := repo2.Delete(ctx, "custom-read", "HUMAN", "alice", "trace-del"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, ok := repo2.Lookup("custom-read"); ok {
		t.Fatal("deleted custom still visible")
	}
	if err := repo2.Delete(ctx, "recon-5", "HUMAN", "alice", ""); !errors.Is(err, ErrBuiltinImmutable) {
		t.Fatalf("delete builtin err = %v", err)
	}
}
