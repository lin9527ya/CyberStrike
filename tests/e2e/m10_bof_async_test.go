//go:build linux

package e2e

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func runBofAsyncAction(t *testing.T, e *e2eEnv, sessionID string, params map[string]any) (string, map[string]any) {
	t.Helper()
	raw, err := json.Marshal(params)
	if err != nil {
		t.Fatal(err)
	}
	out := e.mustCtl("run", sessionID, "linux.bof_async", "--params-json", string(raw),
		"--force", "--wait", "--timeout", "20s")
	if !strings.Contains(out, "COMMITTED") {
		t.Fatalf("bof_async %v did not commit:\n%s", params["action"], out)
	}
	taskID := m4ParseTaskID(t, out)
	idx := strings.Index(out, "Result:\n")
	if idx < 0 {
		t.Fatalf("bof_async output missing Result block:\n%s", out)
	}
	dec := json.NewDecoder(strings.NewReader(strings.TrimSpace(out[idx+len("Result:\n"):])))
	var res map[string]any
	if err := dec.Decode(&res); err != nil {
		t.Fatalf("decode bof_async result: %v\n%s", err, out)
	}
	return taskID, res
}

func waitBofAsyncRegistryState(t *testing.T, e *e2eEnv, jobID, want string) map[string]any {
	t.Helper()
	deadline := time.Now().Add(12 * time.Second)
	var last string
	for {
		out, err := e.ctl("jobs", "list", "--kind", "bof_async", "--all", "--json")
		if err == nil {
			var resp struct {
				Jobs []map[string]any `json:"jobs"`
			}
			if json.Unmarshal([]byte(out), &resp) == nil {
				for _, j := range resp.Jobs {
					if id, _ := j["job_id"].(string); id == jobID {
						state, _ := j["state"].(string)
						if state == want {
							return j
						}
						last = state
					}
				}
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("bof_async registry job %s did not reach state %s (last=%q err=%v out=%s)", jobID, want, last, err, out)
		}
		time.Sleep(150 * time.Millisecond)
	}
}

func TestM10BofAsyncJobLifecycle(t *testing.T) {
	if testing.Short() {
		t.Skip("M10 async BOF e2e skipped in -short")
	}
	e, sessionID := m8StartEnv(t, "m10-bof-async")
	root := repoRoot(t)
	demo := filepath.Join(root, "tests", "e2e", "testdata", "bof_demo.o")
	spin := filepath.Join(root, "tests", "e2e", "testdata", "bof_spin.o")

	// Start a short BOF job and poll until completed; the isolated child runs
	// bof_demo.o with default 4-byte args => return_value 15.
	_, start := runBofAsyncAction(t, e, sessionID, map[string]any{"path": demo})
	jobID, _ := start["job_id"].(string)
	if !strings.HasPrefix(jobID, "bofjob-") {
		t.Fatalf("start result missing job_id: %+v", start)
	}
	if start["action"] != "start" || start["supported"] != true {
		t.Fatalf("unexpected start result: %+v", start)
	}
	var polled map[string]any
	deadline := time.Now().Add(10 * time.Second)
	for {
		_, polled = runBofAsyncAction(t, e, sessionID, map[string]any{"action": "poll", "job_id": jobID})
		if polled["state"] == "COMPLETED" || polled["state"] == "FAILED" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("async BOF job did not finish: %+v", polled)
		}
		time.Sleep(100 * time.Millisecond)
	}
	if polled["state"] != "COMPLETED" || polled["return_value"] != float64(15) {
		t.Fatalf("unexpected completed poll result: %+v", polled)
	}
	reg := waitBofAsyncRegistryState(t, e, jobID, "COMPLETED")
	if reg["kind"] != "bof_async" || reg["session_id"] != sessionID {
		t.Fatalf("completed job registry entry mismatch: %+v", reg)
	}

	// A second job is never polled by the operator; Workhorse telemetry
	// carries its state and the server registry reaches COMPLETED on its own.
	_, autoStart := runBofAsyncAction(t, e, sessionID, map[string]any{"path": demo})
	autoID, _ := autoStart["job_id"].(string)
	if !strings.HasPrefix(autoID, "bofjob-") {
		t.Fatalf("auto-sync job start result: %+v", autoStart)
	}
	if reg := waitBofAsyncRegistryState(t, e, autoID, "COMPLETED"); reg["kind"] != "bof_async" {
		t.Fatalf("telemetry-reconciled job registry entry mismatch: %+v", reg)
	}
	// Repeated poll from an explicit offset remains readable.
	_, pollAgain := runBofAsyncAction(t, e, sessionID, map[string]any{"action": "poll", "job_id": jobID, "offset": 0})
	if pollAgain["state"] != "COMPLETED" || pollAgain["return_value"] != float64(15) {
		t.Fatalf("re-poll result mismatch: %+v", pollAgain)
	}

	// Long-running spin BOF can be stopped while RUNNING.
	_, running := runBofAsyncAction(t, e, sessionID, map[string]any{"path": spin})
	spinID, _ := running["job_id"].(string)
	if !strings.HasPrefix(spinID, "bofjob-") || running["state"] != "RUNNING" {
		t.Fatalf("spin start result unexpectedly terminal: %+v", running)
	}
	_, stopped := runBofAsyncAction(t, e, sessionID, map[string]any{"action": "stop", "job_id": spinID})
	if stopped["state"] != "STOPPED" || !strings.Contains(stopped["error"].(string), "stopped by operator") {
		t.Fatalf("stop result = %+v", stopped)
	}
	waitBofAsyncRegistryState(t, e, spinID, "CANCELLED")
	_, afterStop := runBofAsyncAction(t, e, sessionID, map[string]any{"action": "poll", "job_id": spinID})
	if afterStop["state"] != "STOPPED" {
		t.Fatalf("poll after stop = %+v", afterStop)
	}

	// Lifetime timeout kills the isolated worker and surfaces a failed state.
	_, timed := runBofAsyncAction(t, e, sessionID, map[string]any{"path": spin, "timeout_ms": 1000})
	timeoutID, _ := timed["job_id"].(string)
	if !strings.HasPrefix(timeoutID, "bofjob-") {
		t.Fatalf("timeout job missing id: %+v", timed)
	}
	time.Sleep(1300 * time.Millisecond)
	_, expired := runBofAsyncAction(t, e, sessionID, map[string]any{"action": "poll", "job_id": timeoutID})
	if expired["state"] != "FAILED" || !strings.Contains(expired["error"].(string), "timed out") {
		t.Fatalf("timeout poll = %+v", expired)
	}
	waitBofAsyncRegistryState(t, e, timeoutID, "FAILED")

	// A timed-out job that is never polled is closed without operator action:
	// Workhorse telemetry reports the FAILED state (and the server deadline
	// reaper is the fallback if telemetry never arrives).
	_, reapedStart := runBofAsyncAction(t, e, sessionID, map[string]any{"path": spin, "timeout_ms": 1000})
	reapedID, _ := reapedStart["job_id"].(string)
	if !strings.HasPrefix(reapedID, "bofjob-") || reapedStart["state"] != "RUNNING" {
		t.Fatalf("reaped job start result: %+v", reapedStart)
	}
	reaped := waitBofAsyncRegistryState(t, e, reapedID, "FAILED")
	if errText, _ := reaped["error"].(string); !strings.Contains(errText, "timed out") && !strings.Contains(errText, "deadline exceeded") {
		t.Fatalf("reaped job error = %q, want timed out/deadline exceeded", errText)
	}

	// List reports no active jobs and retains the finished job records.
	_, listed := runBofAsyncAction(t, e, sessionID, map[string]any{"action": "list"})
	if listed["active"] != float64(0) || listed["count"].(float64) < 3 {
		t.Fatalf("list result = %+v", listed)
	}
	jobs, _ := listed["jobs"].([]any)
	foundCompleted, foundStopped, foundFailed := false, false, false
	for _, raw := range jobs {
		job, _ := raw.(map[string]any)
		switch job["job_id"] {
		case jobID:
			foundCompleted = job["state"] == "COMPLETED"
		case spinID:
			foundStopped = job["state"] == "STOPPED"
		case timeoutID:
			foundFailed = job["state"] == "FAILED"
		}
	}
	if !foundCompleted || !foundStopped || !foundFailed {
		t.Fatalf("list missing expected job states: %+v", listed)
	}

	// Unknown job id fails cleanly with NOT_FOUND.
	out := e.mustCtl("run", sessionID, "linux.bof_async", "--params-json",
		`{"action":"poll","job_id":"bofjob-missing"}`, "--force", "--wait", "--timeout", "15s")
	if !strings.Contains(out, "SEMANTIC_ERROR_CODE_NOT_FOUND") {
		t.Fatalf("missing job did not return NOT_FOUND:\n%s", out)
	}

	// Server job registry cancel flow: jobs kill dispatches a governed
	// linux.bof_async action=stop task; the registry moves RUNNING -> CANCELLING
	// -> CANCELLED and the implant job ends STOPPED.
	_, killStart := runBofAsyncAction(t, e, sessionID, map[string]any{"path": spin})
	killID, _ := killStart["job_id"].(string)
	if !strings.HasPrefix(killID, "bofjob-") || killStart["state"] != "RUNNING" {
		t.Fatalf("kill job start result: %+v", killStart)
	}
	waitBofAsyncRegistryState(t, e, killID, "RUNNING")
	killOut := e.mustCtl("jobs", "kill", killID, "--reason", "operator_cancel")
	if !strings.Contains(killOut, "bof_async") {
		t.Fatalf("jobs kill output missing bof_async kind:\n%s", killOut)
	}
	waitBofAsyncRegistryState(t, e, killID, "CANCELLED")
	_, killedPoll := runBofAsyncAction(t, e, sessionID, map[string]any{"action": "poll", "job_id": killID})
	if killedPoll["state"] != "STOPPED" {
		t.Fatalf("job after registry cancel poll = %+v", killedPoll)
	}

	// Linux in-process BOF crash guard: a null-write COFF raises SIGSEGV and
	// must return PLUGIN_CRASHED without killing the Workhorse session.
	crashObj, err := os.ReadFile(filepath.Join(root, "tests", "e2e", "testdata", "bof_crash.o"))
	if err != nil {
		t.Fatal(err)
	}
	crashParams, _ := json.Marshal(map[string]any{
		"coff_base64": base64.StdEncoding.EncodeToString(crashObj),
		"in_process":  true,
	})
	crashOut := e.mustCtl("run", sessionID, "linux.bof", "--params-json", string(crashParams),
		"--force", "--wait", "--timeout", "15s")
	if !strings.Contains(crashOut, "SEMANTIC_ERROR_CODE_PLUGIN_CRASHED") {
		t.Fatalf("in-process crashing Linux BOF did not return PLUGIN_CRASHED:\n%s", crashOut)
	}
	if !strings.Contains(crashOut, "signal 11") {
		t.Fatalf("in-process crashing Linux BOF detail missing signal 11:\n%s", crashOut)
	}
	whoOut := e.mustCtl("run", sessionID, "linux.whoami", "--wait", "--timeout", "15s")
	if !strings.Contains(whoOut, "COMMITTED") {
		t.Fatalf("workhorse did not survive Linux in-process crash:\n%s", whoOut)
	}
	demoObj, err := os.ReadFile(filepath.Join(root, "tests", "e2e", "testdata", "bof_demo.o"))
	if err != nil {
		t.Fatal(err)
	}
	demoParams, _ := json.Marshal(map[string]any{
		"coff_base64": base64.StdEncoding.EncodeToString(demoObj),
		"args_base64": base64.StdEncoding.EncodeToString([]byte{0, 0, 0, 0}),
		"in_process":  true,
	})
	demoOut := e.mustCtl("run", sessionID, "linux.bof", "--params-json", string(demoParams),
		"--force", "--wait", "--timeout", "15s")
	if !strings.Contains(demoOut, "COMMITTED") || !strings.Contains(demoOut, `"return_value"`) || !strings.Contains(demoOut, "15") {
		t.Fatalf("normal Linux in-process BOF after crash did not commit 15:\n%s", demoOut)
	}
}
