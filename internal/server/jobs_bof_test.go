package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/task"
	"github.com/cyberstrike/cyberstrike/internal/worldmodel"
)

func seedBofAsyncServerSession(t *testing.T, env *webTestEnv, sid string) {
	t.Helper()
	now := time.Now().UTC().UnixMilli()
	listenerID := "lis-" + sid
	db := env.app.store.DB()
	if _, err := db.Exec(`
INSERT INTO listeners (listener_id, name, url, vrf_id, allowed_cidrs_json, status, created_at, updated_at)
VALUES (?, ?, 'http://127.0.0.1:8080', 'vrf-lab', '["127.0.0.0/8"]', 'ACTIVE', ?, ?)`,
		listenerID, listenerID, now, now); err != nil {
		t.Fatalf("seed listener: %v", err)
	}
	if _, err := db.Exec(`
INSERT INTO sessions (session_id, entity_id, implant_uuid, vrf_id, listener_id, state,
 sleep_sec, jitter_pct, last_seen_at, created_at, metadata_json)
VALUES (?, ?, ?, 'vrf-lab', ?, 'ONLINE', 1, 10, ?, ?, '{"ips":["127.0.0.1"]}')`,
		sid, "ent-"+sid, "imp-"+sid, listenerID, now, now); err != nil {
		t.Fatalf("seed session: %v", err)
	}
}

func bofAsyncStructPayload(t *testing.T, fields map[string]any) []byte {
	t.Helper()
	st, err := structpb.NewStruct(fields)
	if err != nil {
		t.Fatalf("struct payload: %v", err)
	}
	raw, err := proto.Marshal(st)
	if err != nil {
		t.Fatalf("marshal struct payload: %v", err)
	}
	return raw
}

func createDispatchBofTask(t *testing.T, app *App, sid, idem, trace, params string) *pb.Task {
	t.Helper()
	ctx := context.Background()
	tk, err := app.tasks.Create(ctx, task.CreateInput{
		SessionID: sid, CapabilityID: "linux.bof_async", ParamsJSON: []byte(params),
		IdempotencyKey: idem, TraceID: trace, ActorID: "alice",
		ActorKind: pb.ActorKind_ACTOR_KIND_HUMAN, ActorPriority: 1, Force: true,
	})
	if err != nil {
		t.Fatalf("create bof_async task %s: %v", idem, err)
	}
	if tk.GetState() != pb.TaskState_TASK_STATE_QUEUED {
		t.Fatalf("bof_async task %s state=%v, want QUEUED (verdict=%v)", idem, tk.GetState(), tk.GetPolicyVerdict())
	}
	if _, err := app.tasks.DispatchForSession(ctx, sid); err != nil {
		t.Fatalf("dispatch %s: %v", idem, err)
	}
	return tk
}

func commitBofStructResult(t *testing.T, app *App, sid, taskID string, fields map[string]any) {
	t.Helper()
	if err := app.tasks.HandleResults(context.Background(), sid, []*pb.TaskResult{{
		TaskId: taskID, ErrorCode: pb.SemanticErrorCode_SEMANTIC_ERROR_CODE_OK,
		Payload: bofAsyncStructPayload(t, fields), PayloadType: "google.protobuf.Struct",
	}}); err != nil {
		t.Fatalf("commit bof result %s: %v", taskID, err)
	}
}

func findBofAsyncStopTask(t *testing.T, app *App, jobID string) (string, string) {
	t.Helper()
	rows, err := app.store.DB().Query(`SELECT task_id, state, params_blob FROM tasks WHERE capability_id = 'linux.bof_async' ORDER BY created_at DESC`)
	if err != nil {
		t.Fatalf("query tasks: %v", err)
	}
	defer rows.Close()
	for rows.Next() {
		var taskID, state string
		var params []byte
		if err := rows.Scan(&taskID, &state, &params); err != nil {
			t.Fatalf("scan task: %v", err)
		}
		var p struct {
			Action string `json:"action"`
			JobID  string `json:"job_id"`
		}
		if json.Unmarshal(params, &p) == nil && p.Action == "stop" && p.JobID == jobID {
			return taskID, state
		}
	}
	return "", ""
}

func TestBofAsyncTaskResultsRegisterAndUpdateServerJobs(t *testing.T) {
	env := newWebTestEnv(t)
	world := worldmodel.New(env.app.store)
	tasks := task.New(env.app.store, world, nil)
	tasks.SetResultObserver(env.app.observeTaskResult)
	env.app.tasks = tasks
	ctx := context.Background()
	sid := "sess-bof-registry"
	seedBofAsyncServerSession(t, env, sid)

	const jobOne = "bofjob-1111111111111111"
	start := createDispatchBofTask(t, env.app, sid, "bof-start-1", "trace-bof-1", `{"action":"start","path":"/tmp/demo.o"}`)
	commitBofStructResult(t, env.app, sid, start.GetTaskId(), map[string]any{
		"supported": true, "action": "start", "job_id": jobOne, "state": "RUNNING", "entry": "go",
	})
	rec := env.app.jobManager().get(jobOne)
	if rec == nil {
		t.Fatal("async BOF start result did not register a server job")
	}
	snap := rec.snapshot()
	if snap.GetKind() != jobKindBofAsync || snap.GetState() != jobStateRunning || !snap.GetCancelable() ||
		snap.GetSessionId() != sid || snap.GetVrfId() != "vrf-lab" || snap.GetOperator() != "alice" ||
		snap.GetSummary() != "async BOF go" {
		t.Fatalf("registered bof_async job = %+v", snap)
	}

	// A running poll keeps the job active; a completed poll closes it once.
	poll1 := createDispatchBofTask(t, env.app, sid, "bof-poll-1", "trace-bof-2", `{"action":"poll","job_id":"`+jobOne+`"}`)
	commitBofStructResult(t, env.app, sid, poll1.GetTaskId(), map[string]any{
		"supported": true, "action": "poll", "job_id": jobOne, "state": "RUNNING", "output": "",
		"offset": 0, "next_offset": 0, "output_bytes": 12,
	})
	if got := env.app.jobManager().get(jobOne).snapshot(); got.GetState() != jobStateRunning || got.GetBytesOut() != 12 {
		t.Fatalf("running poll job = %+v, want RUNNING bytes_out=12", got)
	}
	poll2 := createDispatchBofTask(t, env.app, sid, "bof-poll-2", "trace-bof-3", `{"action":"poll","job_id":"`+jobOne+`"}`)
	commitBofStructResult(t, env.app, sid, poll2.GetTaskId(), map[string]any{
		"supported": true, "action": "poll", "job_id": jobOne, "state": "COMPLETED", "return_value": 15,
		"output_bytes": 25,
	})
	got := env.app.jobManager().get(jobOne).snapshot()
	if got.GetState() != jobStateCompleted || got.GetFinishedAt() == nil || got.GetCancelable() ||
		got.GetBytesOut() != 25 {
		t.Fatalf("completed poll job = %+v", got)
	}
	countClosed := func(jobID string) int {
		var n int
		if err := env.app.store.DB().QueryRow(`SELECT COUNT(1) FROM outbox WHERE topic = 'job.closed' AND aggregate_id = ?`, jobID).Scan(&n); err != nil {
			t.Fatalf("count job.closed: %v", err)
		}
		return n
	}
	if n := countClosed(jobOne); n != 1 {
		t.Fatalf("job.closed count for %s = %d, want 1", jobOne, n)
	}
	// A repeated terminal poll must not emit a duplicate close event.
	poll3 := createDispatchBofTask(t, env.app, sid, "bof-poll-3", "trace-bof-4", `{"action":"poll","job_id":"`+jobOne+`"}`)
	commitBofStructResult(t, env.app, sid, poll3.GetTaskId(), map[string]any{
		"supported": true, "action": "poll", "job_id": jobOne, "state": "COMPLETED", "return_value": 15,
	})
	if n := countClosed(jobOne); n != 1 {
		t.Fatalf("duplicate poll emitted job.closed count=%d, want 1", n)
	}

	// Invalid result job ids are ignored.
	badStart := createDispatchBofTask(t, env.app, sid, "bof-start-bad", "trace-bof-bad", `{"action":"start","path":"/tmp/demo.o"}`)
	commitBofStructResult(t, env.app, sid, badStart.GetTaskId(), map[string]any{
		"supported": true, "action": "start", "job_id": "not-a-job", "state": "RUNNING", "entry": "go",
	})
	if env.app.jobManager().get("not-a-job") != nil {
		t.Fatal("invalid job id was registered")
	}

	// CancelJob on a running bof_async job dispatches a governed stop task and
	// stays CANCELLING until its result arrives.
	const jobTwo = "bofjob-2222222222222222"
	start2 := createDispatchBofTask(t, env.app, sid, "bof-start-2", "trace-bof-5", `{"action":"start","path":"/tmp/spin.o"}`)
	commitBofStructResult(t, env.app, sid, start2.GetTaskId(), map[string]any{
		"supported": true, "action": "start", "job_id": jobTwo, "state": "RUNNING", "entry": "go",
	})
	cs := NewControlServer(env.app)
	cancelResp, err := cs.CancelJob(crudAuthContext(t, env), &pb.CancelJobRequest{JobId: jobTwo, Reason: "operator_cancel"})
	if err != nil {
		t.Fatalf("CancelJob bof_async: %v", err)
	}
	if cancelResp.GetJob().GetState() != jobStateCancelling {
		t.Fatalf("cancel response state=%s, want CANCELLING", cancelResp.GetJob().GetState())
	}
	stopTaskID, stopState := findBofAsyncStopTask(t, env.app, jobTwo)
	if stopTaskID == "" || stopState != task.StateQueued {
		t.Fatalf("stop task = id %q state %q, want QUEUED", stopTaskID, stopState)
	}
	if _, err := env.app.tasks.DispatchForSession(ctx, sid); err != nil {
		t.Fatalf("dispatch stop task: %v", err)
	}
	commitBofStructResult(t, env.app, sid, stopTaskID, map[string]any{
		"supported": true, "action": "stop", "job_id": jobTwo, "state": "STOPPED", "error": "stopped by operator",
	})
	finished := env.app.jobManager().get(jobTwo).snapshot()
	if finished.GetState() != jobStateCancelled || !strings.Contains(finished.GetError(), "stopped by operator") {
		t.Fatalf("after stop result job = %+v", finished)
	}
	var canceledEvents int
	if err := env.app.store.DB().QueryRow(`SELECT COUNT(1) FROM outbox WHERE topic = 'job.canceled' AND aggregate_id = ?`, jobTwo).Scan(&canceledEvents); err != nil || canceledEvents != 1 {
		t.Fatalf("job.canceled count=%d err=%v, want 1", canceledEvents, err)
	}
	if n := countClosed(jobTwo); n != 1 {
		t.Fatalf("job.closed count for %s = %d, want 1", jobTwo, n)
	}
}

func TestBofAsyncDeadlineReaper(t *testing.T) {
	env := newWebTestEnv(t)
	now := time.Now().UTC()
	expired, err := env.app.registerJob(context.Background(), jobSpec{
		Kind: jobKindBofAsync, SessionID: "sess-reap", Operator: "alice",
		Summary: "async BOF go", DeadlineAt: now.Add(-10 * time.Second),
	})
	if err != nil {
		t.Fatalf("register expired job: %v", err)
	}
	future, err := env.app.registerJob(context.Background(), jobSpec{
		Kind: jobKindBofAsync, SessionID: "sess-reap", Operator: "alice",
		Summary: "async BOF live", DeadlineAt: now.Add(time.Minute),
	})
	if err != nil {
		t.Fatalf("register future job: %v", err)
	}
	if n := env.app.reapExpiredBofAsyncJobs(now); n != 1 {
		t.Fatalf("reaped = %d, want 1", n)
	}
	got := env.app.jobManager().get(expired.jobID).snapshot()
	if got.GetState() != jobStateFailed || !strings.Contains(got.GetError(), "deadline exceeded") {
		t.Fatalf("expired job = %+v", got)
	}
	if live := env.app.jobManager().get(future.jobID).snapshot(); live.GetState() != jobStateRunning {
		t.Fatalf("future job changed state: %+v", live)
	}
	if n := env.app.reapExpiredBofAsyncJobs(now); n != 0 {
		t.Fatalf("second reap = %d, want 0", n)
	}
	var closed int
	if err := env.app.store.DB().QueryRow(`SELECT COUNT(1) FROM outbox WHERE topic = 'job.closed' AND aggregate_id = ?`, expired.jobID).Scan(&closed); err != nil {
		t.Fatalf("count job.closed: %v", err)
	}
	if closed != 1 {
		t.Fatalf("job.closed count = %d, want 1", closed)
	}
}

func TestBofAsyncTelemetryReconcilesServerJob(t *testing.T) {
	env := newWebTestEnv(t)
	world := worldmodel.New(env.app.store)
	tasks := task.New(env.app.store, world, nil)
	tasks.SetResultObserver(env.app.observeTaskResult)
	env.app.tasks = tasks
	sid := "sess-bof-telemetry"
	seedBofAsyncServerSession(t, env, sid)

	const jobID = "bofjob-3333333333333333"
	start := createDispatchBofTask(t, env.app, sid, "bof-tele-start", "trace-bof-tele", `{"action":"start","path":"/tmp/demo.o"}`)
	commitBofStructResult(t, env.app, sid, start.GetTaskId(), map[string]any{
		"supported": true, "action": "start", "job_id": jobID, "state": "RUNNING", "entry": "go",
		"deadline_at_ms": time.Now().Add(time.Minute).UnixMilli(),
	})
	if rec := env.app.jobManager().get(jobID); rec == nil || rec.snapshot().GetState() != jobStateRunning {
		t.Fatalf("start did not register job: %+v", rec)
	}

	telemetry := func(fields map[string]any) []byte {
		raw, err := json.Marshal(map[string]any{"bof_jobs": []map[string]any{fields}})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	// Wrong session or invalid id must be ignored.
	env.app.observeBofAsyncTelemetry("other-session", telemetry(map[string]any{
		"job_id": jobID, "state": "COMPLETED",
	}))
	env.app.observeBofAsyncTelemetry(sid, telemetry(map[string]any{
		"job_id": "bad-id", "state": "COMPLETED",
	}))
	if got := env.app.jobManager().get(jobID).snapshot(); got.GetState() != jobStateRunning {
		t.Fatalf("ignored telemetry changed job to %+v", got)
	}
	// Running telemetry updates bytes_out.
	env.app.observeBofAsyncTelemetry(sid, telemetry(map[string]any{
		"job_id": jobID, "state": "RUNNING", "output_bytes": 7,
	}))
	if got := env.app.jobManager().get(jobID).snapshot(); got.GetState() != jobStateRunning || got.GetBytesOut() != 7 {
		t.Fatalf("running telemetry job = %+v", got)
	}
	// Terminal telemetry closes the job and emits job.closed once.
	env.app.observeBofAsyncTelemetry(sid, telemetry(map[string]any{
		"job_id": jobID, "state": "COMPLETED", "output_bytes": 20,
	}))
	got := env.app.jobManager().get(jobID).snapshot()
	if got.GetState() != jobStateCompleted || got.GetBytesOut() != 20 || got.GetCancelable() {
		t.Fatalf("completed telemetry job = %+v", got)
	}
	env.app.observeBofAsyncTelemetry(sid, telemetry(map[string]any{
		"job_id": jobID, "state": "COMPLETED", "output_bytes": 20,
	}))
	var closed int
	if err := env.app.store.DB().QueryRow(`SELECT COUNT(1) FROM outbox WHERE topic = 'job.closed' AND aggregate_id = ?`, jobID).Scan(&closed); err != nil {
		t.Fatalf("count job.closed: %v", err)
	}
	if closed != 1 {
		t.Fatalf("job.closed count = %d, want 1", closed)
	}
}

func TestBofAsyncTelemetryRecoversUnknownRunningJob(t *testing.T) {
	env := newWebTestEnv(t)
	world := worldmodel.New(env.app.store)
	tasks := task.New(env.app.store, world, nil)
	tasks.SetResultObserver(env.app.observeTaskResult)
	env.app.tasks = tasks
	sid := "sess-bof-recover"
	seedBofAsyncServerSession(t, env, sid)

	telemetry := func(jobID, state string, outputBytes int64) []byte {
		raw, err := json.Marshal(map[string]any{"bof_jobs": []map[string]any{{
			"job_id": jobID, "entry": "go", "state": state,
			"output_bytes":   outputBytes,
			"deadline_at_ms": time.Now().Add(time.Minute).UnixMilli(),
			"error":          "",
		}}})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}

	// Unknown sessions are ignored.
	env.app.observeBofAsyncTelemetry("missing-session", telemetry("bofjob-5555555555555555", "RUNNING", 1))
	if env.app.jobManager().get("bofjob-5555555555555555") != nil {
		t.Fatal("recovered job registered for missing session")
	}

	// Running telemetry for an unknown job registers it (Teamserver restart recovery).
	const recoveredID = "bofjob-4444444444444444"
	env.app.observeBofAsyncTelemetry(sid, telemetry(recoveredID, "RUNNING", 5))
	rec := env.app.jobManager().get(recoveredID)
	if rec == nil {
		t.Fatal("running job was not recovered from telemetry")
	}
	snap := rec.snapshot()
	if snap.GetKind() != jobKindBofAsync || snap.GetState() != jobStateRunning || !snap.GetCancelable() ||
		snap.GetSessionId() != sid || snap.GetVrfId() != "vrf-lab" || snap.GetSummary() != "async BOF go" ||
		snap.GetOperator() != "operator" || snap.GetBytesOut() != 5 || !strings.Contains(snap.GetParamsJson(), "recovered") {
		t.Fatalf("recovered job = %+v", snap)
	}
	// Terminal telemetry closes the recovered job; subsequent unknown terminal snapshots are ignored.
	env.app.observeBofAsyncTelemetry(sid, telemetry(recoveredID, "COMPLETED", 9))
	if got := env.app.jobManager().get(recoveredID).snapshot(); got.GetState() != jobStateCompleted || got.GetBytesOut() != 9 {
		t.Fatalf("completed recovered job = %+v", got)
	}
	const terminalUnknown = "bofjob-6666666666666666"
	env.app.observeBofAsyncTelemetry(sid, telemetry(terminalUnknown, "COMPLETED", 3))
	if env.app.jobManager().get(terminalUnknown) != nil {
		t.Fatal("unknown terminal job should not be registered as active")
	}
}

func TestBofAsyncJobsPersistedAcrossRestart(t *testing.T) {
	env := newWebTestEnv(t)
	world := worldmodel.New(env.app.store)
	tasks := task.New(env.app.store, world, nil)
	tasks.SetResultObserver(env.app.observeTaskResult)
	env.app.tasks = tasks
	sid := "sess-bof-persist"
	seedBofAsyncServerSession(t, env, sid)

	const jobOne = "bofjob-7777777777777777"
	start := createDispatchBofTask(t, env.app, sid, "bof-persist-start", "trace-bof-persist", `{"action":"start","path":"/tmp/demo.o"}`)
	commitBofStructResult(t, env.app, sid, start.GetTaskId(), map[string]any{
		"supported": true, "action": "start", "job_id": jobOne, "state": "RUNNING", "entry": "go",
		"deadline_at_ms": time.Now().Add(time.Minute).UnixMilli(),
	})
	poll1 := createDispatchBofTask(t, env.app, sid, "bof-persist-poll1", "trace-bof-persist", `{"action":"poll","job_id":"`+jobOne+`"}`)
	commitBofStructResult(t, env.app, sid, poll1.GetTaskId(), map[string]any{
		"supported": true, "action": "poll", "job_id": jobOne, "state": "RUNNING", "output_bytes": 12,
	})
	poll2 := createDispatchBofTask(t, env.app, sid, "bof-persist-poll2", "trace-bof-persist", `{"action":"poll","job_id":"`+jobOne+`"}`)
	commitBofStructResult(t, env.app, sid, poll2.GetTaskId(), map[string]any{
		"supported": true, "action": "poll", "job_id": jobOne, "state": "COMPLETED", "output_bytes": 25,
		"return_value": 15,
	})
	var state, entry, errMsg string
	var outputBytes, finishedAt int64
	if err := env.app.store.DB().QueryRow(`
SELECT state, entry, output_bytes, error, finished_at FROM async_bof_jobs WHERE job_id = ?`, jobOne).
		Scan(&state, &entry, &outputBytes, &errMsg, &finishedAt); err != nil {
		t.Fatalf("load persisted completed job: %v", err)
	}
	if state != jobStateCompleted || entry != "go" || outputBytes != 25 || finishedAt == 0 {
		t.Fatalf("persisted completed job state=%s entry=%s bytes=%d finished=%d err=%s", state, entry, outputBytes, finishedAt, errMsg)
	}

	// A fresh App (simulating Teamserver restart) loads persisted history.
	app2 := &App{store: env.app.store}
	if err := app2.loadPersistedBofAsyncJobs(context.Background()); err != nil {
		t.Fatalf("load persisted history: %v", err)
	}
	loaded := app2.jobManager().get(jobOne)
	if loaded == nil {
		t.Fatal("persisted completed job not loaded into registry")
	}
	snap := loaded.snapshot()
	if snap.GetState() != jobStateCompleted || snap.GetBytesOut() != 25 || snap.GetSessionId() != sid ||
		snap.GetVrfId() != "vrf-lab" || snap.GetSummary() != "async BOF go" || snap.GetFinishedAt() == nil {
		t.Fatalf("loaded persisted job = %+v", snap)
	}

	// A running job persisted before restart is marked failed on load and can
	// still be recovered from Workhorse telemetry afterwards.
	const jobTwo = "bofjob-8888888888888888"
	start2 := createDispatchBofTask(t, env.app, sid, "bof-persist-start2", "trace-bof-persist", `{"action":"start","path":"/tmp/spin.o"}`)
	commitBofStructResult(t, env.app, sid, start2.GetTaskId(), map[string]any{
		"supported": true, "action": "start", "job_id": jobTwo, "state": "RUNNING", "entry": "go",
		"deadline_at_ms": time.Now().Add(time.Minute).UnixMilli(),
	})
	if err := app2.loadPersistedBofAsyncJobs(context.Background()); err != nil {
		t.Fatalf("reload persisted history: %v", err)
	}
	stale := app2.jobManager().get(jobTwo).snapshot()
	if stale.GetState() != jobStateFailed || !strings.Contains(stale.GetError(), "server restarted") {
		t.Fatalf("stale running job after restart = %+v", stale)
	}
	telemetry := func(jobID, state string, outputBytes int64) []byte {
		raw, _ := json.Marshal(map[string]any{"bof_jobs": []map[string]any{{
			"job_id": jobID, "entry": "go", "state": state, "output_bytes": outputBytes,
			"deadline_at_ms": time.Now().Add(time.Minute).UnixMilli(),
		}}})
		return raw
	}
	app2.observeBofAsyncTelemetry(sid, telemetry(jobTwo, "RUNNING", 7))
	recovered := app2.jobManager().get(jobTwo).snapshot()
	if recovered.GetState() != jobStateRunning || !recovered.GetCancelable() || recovered.GetBytesOut() != 7 {
		t.Fatalf("recovered job over persisted stale row = %+v", recovered)
	}
	app2.observeBofAsyncTelemetry(sid, telemetry(jobTwo, "COMPLETED", 19))
	if err := env.app.store.DB().QueryRow(`SELECT state, output_bytes FROM async_bof_jobs WHERE job_id = ?`, jobTwo).Scan(&state, &outputBytes); err != nil {
		t.Fatalf("load recovered persisted row: %v", err)
	}
	if state != jobStateCompleted || outputBytes != 19 {
		t.Fatalf("recovered persisted row state=%s bytes=%d, want COMPLETED/19", state, outputBytes)
	}
}

func TestBofAsyncPollOutputStreamsOutboxEvents(t *testing.T) {
	env := newWebTestEnv(t)
	world := worldmodel.New(env.app.store)
	tasks := task.New(env.app.store, world, nil)
	tasks.SetResultObserver(env.app.observeTaskResult)
	env.app.tasks = tasks
	sid := "sess-bof-output"
	seedBofAsyncServerSession(t, env, sid)

	const jobID = "bofjob-9999999999999999"
	start := createDispatchBofTask(t, env.app, sid, "bof-out-start", "trace-bof-out", `{"action":"start","path":"/tmp/demo.o"}`)
	commitBofStructResult(t, env.app, sid, start.GetTaskId(), map[string]any{
		"supported": true, "action": "start", "job_id": jobID, "state": "RUNNING", "entry": "go",
		"deadline_at_ms": time.Now().Add(time.Minute).UnixMilli(),
	})
	pollSeq := 0
	poll := func(output string, offset, nextOffset int64) {
		t.Helper()
		pollSeq++
		idem := "bof-out-poll-" + string(rune('a'+pollSeq))
		tk := createDispatchBofTask(t, env.app, sid, idem, "trace-bof-out", `{"action":"poll","job_id":"`+jobID+`"}`)
		commitBofStructResult(t, env.app, sid, tk.GetTaskId(), map[string]any{
			"supported": true, "action": "poll", "job_id": jobID, "state": "RUNNING",
			"output": output, "offset": offset, "next_offset": nextOffset,
			"output_bytes": nextOffset, "truncated": false,
		})
	}
	type outputEvent struct {
		JobID        string `json:"job_id"`
		SessionID    string `json:"session_id"`
		Offset       int64  `json:"offset"`
		NextOffset   int64  `json:"next_offset"`
		OutputBase64 string `json:"output_base64"`
		Remaining    int64  `json:"remaining_bytes"`
		Truncated    bool   `json:"truncated"`
	}
	events := func() []outputEvent {
		t.Helper()
		rows, err := env.app.store.DB().Query(`SELECT payload FROM outbox WHERE topic = 'job.output' AND aggregate_id = ? ORDER BY seq`, jobID)
		if err != nil {
			t.Fatalf("query job.output: %v", err)
		}
		defer rows.Close()
		var out []outputEvent
		for rows.Next() {
			var raw []byte
			if err := rows.Scan(&raw); err != nil {
				t.Fatal(err)
			}
			var ev outputEvent
			if err := json.Unmarshal(raw, &ev); err != nil {
				t.Fatalf("decode job.output: %v", err)
			}
			out = append(out, ev)
		}
		return out
	}

	poll("hello ", 0, 6)
	evs := events()
	if len(evs) != 1 {
		t.Fatalf("events after first poll = %d, want 1", len(evs))
	}
	decoded, _ := base64.StdEncoding.DecodeString(evs[0].OutputBase64)
	if string(decoded) != "hello " || evs[0].Offset != 0 || evs[0].NextOffset != 6 ||
		evs[0].JobID != jobID || evs[0].SessionID != sid || evs[0].Remaining != 0 || evs[0].Truncated {
		t.Fatalf("first output event = %+v decoded=%q", evs[0], decoded)
	}

	// Re-polling the same range emits nothing new.
	poll("hello ", 0, 6)
	if evs = events(); len(evs) != 1 {
		t.Fatalf("duplicate poll emitted events: %d", len(evs))
	}
	// A longer cumulative snapshot only emits the un-emitted suffix.
	poll("hello world", 0, 11)
	evs = events()
	if len(evs) != 2 {
		t.Fatalf("events after suffix poll = %d, want 2", len(evs))
	}
	decoded, _ = base64.StdEncoding.DecodeString(evs[1].OutputBase64)
	if string(decoded) != "world" || evs[1].Offset != 6 || evs[1].NextOffset != 11 {
		t.Fatalf("suffix event = %+v decoded=%q", evs[1], decoded)
	}

	// A large snapshot is split into bounded 4 KiB events with contiguous offsets.
	large := strings.Repeat("a", 9000)
	poll(large, 0, 9000)
	evs = events()
	if len(evs) != 5 {
		t.Fatalf("events after large poll = %d, want 5", len(evs))
	}
	cursor := int64(11)
	var total int
	for _, ev := range evs[2:] {
		chunk, _ := base64.StdEncoding.DecodeString(ev.OutputBase64)
		if ev.Offset != cursor || ev.NextOffset != cursor+int64(len(chunk)) || len(chunk) == 0 || len(chunk) > 4096 {
			t.Fatalf("large output event = offset %d next %d len %d (want offset %d)", ev.Offset, ev.NextOffset, len(chunk), cursor)
		}
		cursor = ev.NextOffset
		total += len(chunk)
	}
	if total != 9000-11 || cursor != 9000 {
		t.Fatalf("large output total=%d cursor=%d, want %d/9000", total, cursor, 9000-11)
	}
}
