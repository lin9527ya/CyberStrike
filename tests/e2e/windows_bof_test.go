//go:build windows

package e2e

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func startWindowsBofEnv(t *testing.T) (*e2eEnv, string) {
	t.Helper()
	root := repoRoot(t)
	dir := t.TempDir()
	binDir := filepath.Join(dir, "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	e := &e2eEnv{
		t: t, root: root, dir: dir,
		dataDir: filepath.Join(dir, "data"), xdg: filepath.Join(dir, "xdg"),
		tsLog: filepath.Join(dir, "teamserver.log"), whLog: filepath.Join(dir, "workhorse.log"),
	}
	e.teamserver = buildBinary(t, root, binDir, "./cmd/teamserver", "teamserver.exe")
	e.c2ctl = buildBinary(t, root, binDir, "./cmd/c2ctl", "c2ctl.exe")
	e.workhorse = buildRustWorkhorse(t, root, binDir)
	e.adminAddr = fmt.Sprintf("127.0.0.1:%d", freePort(t))
	e.implantAddr = fmt.Sprintf("127.0.0.1:%d", freePort(t))
	t.Cleanup(func() {
		if e.whCmd != nil && e.whCmd.Process != nil {
			_ = e.whCmd.Process.Kill()
			_, _ = e.whCmd.Process.Wait()
		}
		e.stopTeamserver()
		if t.Failed() {
			if b, err := os.ReadFile(e.tsLog); err == nil {
				t.Logf("teamserver log:\n%s", b)
			}
			if b, err := os.ReadFile(e.whLog); err == nil {
				t.Logf("workhorse log:\n%s", b)
			}
		}
	})
	e.startTeamserver()
	e.login()
	scopeArgs := []string{"listener", "create", "--name", "win-bof",
		"--url", "http://" + e.implantAddr, "--vrf", "vrf-win-bof"}
	for _, scope := range testScopes() {
		scopeArgs = append(scopeArgs, "--scope", scope)
	}
	listenerID := strings.Fields(e.mustCtl(scopeArgs...))[1]
	cfgPath := filepath.Join(e.dir, "implant.json")
	e.mustCtl("implant", "enroll", "--listener", listenerID, "--name", "win-bof-implant",
		"--out", cfgPath, "--sleep", "1", "--jitter", "10", "--indirect-syscall", "--telemetry-evasion", "--api-unhook", "--call-stack-spoof")
	cfgRaw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	var embedded struct {
		IndirectSyscall  bool `json:"indirect_syscall"`
		TelemetryEvasion bool `json:"telemetry_evasion"`
		ApiUnhook        bool `json:"api_unhook"`
		CallStackSpoof   bool `json:"call_stack_spoof"`
	}
	if err := json.Unmarshal(cfgRaw, &embedded); err != nil || !embedded.IndirectSyscall || !embedded.TelemetryEvasion || !embedded.ApiUnhook || !embedded.CallStackSpoof {
		t.Fatalf("enroll config missing indirect_syscall/telemetry_evasion/api_unhook/call_stack_spoof=true: err=%v raw=%s", err, cfgRaw)
	}
	whLog, err := os.OpenFile(e.whLog, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	e.whCmd = exec.Command(e.workhorse, "-config", cfgPath)
	e.whCmd.Stdout = whLog
	e.whCmd.Stderr = whLog
	if err := e.whCmd.Start(); err != nil {
		_ = whLog.Close()
		t.Fatalf("start workhorse: %v", err)
	}
	_ = whLog.Close()
	return e, e.waitForSession()
}

func winBofAsyncAction(t *testing.T, e *e2eEnv, sessionID string, params map[string]any) map[string]any {
	t.Helper()
	raw, err := json.Marshal(params)
	if err != nil {
		t.Fatal(err)
	}
	out := e.mustCtl("run", sessionID, "linux.bof_async", "--params-json", string(raw),
		"--force", "--wait", "--timeout", "20s")
	if !strings.Contains(out, "COMMITTED") {
		t.Fatalf("bof_async action did not commit:\n%s", out)
	}
	idx := strings.Index(out, "Result:\n")
	if idx < 0 {
		t.Fatalf("bof_async output missing Result block:\n%s", out)
	}
	var res map[string]any
	if err := json.NewDecoder(strings.NewReader(strings.TrimSpace(out[idx+len("Result:\n"):]))).Decode(&res); err != nil {
		t.Fatalf("decode bof_async result: %v\n%s", err, out)
	}
	return res
}

func winPackBeaconArgs() []byte {
	var payload bytes.Buffer
	writeLen := func(data []byte) {
		_ = binary.Write(&payload, binary.LittleEndian, uint32(len(data)))
		payload.Write(data)
	}
	writeLen([]byte("world\x00"))
	_ = binary.Write(&payload, binary.LittleEndian, int32(42))
	_ = binary.Write(&payload, binary.LittleEndian, int16(7))
	out := make([]byte, 4+payload.Len())
	binary.LittleEndian.PutUint32(out[:4], uint32(payload.Len()))
	copy(out[4:], payload.Bytes())
	return out
}

func TestWindowsBofAsyncStreamingAndInProcessCrashGuard(t *testing.T) {
	if testing.Short() {
		t.Skip("Windows BOF async/crash e2e skipped in -short")
	}
	e, sessionID := startWindowsBofEnv(t)
	root := repoRoot(t)

	// Async BOF sensor job in streaming mode: Beacon output is delivered
	// incrementally by poll on the real Windows Workhorse helper process.
	beaconObj, err := os.ReadFile(filepath.Join(root, "tests", "e2e", "testdata", "bof_beacon_demo.o"))
	if err != nil {
		t.Fatal(err)
	}
	start := winBofAsyncAction(t, e, sessionID, map[string]any{
		"coff_base64": base64.StdEncoding.EncodeToString(beaconObj),
		"args_base64": base64.StdEncoding.EncodeToString(winPackBeaconArgs()),
	})
	jobID, _ := start["job_id"].(string)
	if !strings.HasPrefix(jobID, "bofjob-") {
		t.Fatalf("async start missing job id: %+v", start)
	}
	var polled map[string]any
	deadline := time.Now().Add(10 * time.Second)
	for {
		polled = winBofAsyncAction(t, e, sessionID, map[string]any{"action": "poll", "job_id": jobID})
		if polled["state"] == "COMPLETED" || polled["state"] == "FAILED" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("async streaming job did not finish: %+v", polled)
		}
		time.Sleep(100 * time.Millisecond)
	}
	output, _ := polled["output"].(string)
	if polled["state"] != "COMPLETED" {
		t.Fatalf("async streaming job failed: %+v", polled)
	}
	for _, want := range []string{"hello world 42 pid=", "fmt:42", "raw-output", "spawn=C:\\Windows\\System32\\rundll32.exe"} {
		if !strings.Contains(output, want) {
			t.Fatalf("streamed async BOF output missing %q:\n%s", want, output)
		}
	}

	// Stop a long-running async job on Windows too.
	spinPath := filepath.Join(root, "tests", "e2e", "testdata", "bof_spin.o")
	spinStart := winBofAsyncAction(t, e, sessionID, map[string]any{"path": spinPath})
	spinID, _ := spinStart["job_id"].(string)
	if spinStart["state"] != "RUNNING" {
		t.Fatalf("spin job unexpectedly terminal: %+v", spinStart)
	}
	stopped := winBofAsyncAction(t, e, sessionID, map[string]any{"action": "stop", "job_id": spinID})
	if stopped["state"] != "STOPPED" {
		t.Fatalf("spin stop result: %+v", stopped)
	}

	// In-process BOF crash containment on the real Workhorse: a null-write
	// COFF must return PLUGIN_CRASHED without killing the session process.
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
		t.Fatalf("in-process crashing BOF did not return PLUGIN_CRASHED:\n%s", crashOut)
	}
	whoOut := e.mustCtl("run", sessionID, "linux.whoami", "--wait", "--timeout", "15s")
	if !strings.Contains(whoOut, "COMMITTED") {
		t.Fatalf("workhorse did not survive in-process crash:\n%s", whoOut)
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
		t.Fatalf("normal in-process BOF after crash did not commit 15:\n%s", demoOut)
	}
}
