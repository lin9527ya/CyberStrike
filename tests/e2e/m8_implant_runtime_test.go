//go:build linux

package e2e

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func m8SHA256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// m8StartEnv boots a real Teamserver + Workhorse session for the M8 implant
// runtime and capability-pack tests.
func m8StartEnv(t *testing.T, name string) (*e2eEnv, string) {
	t.Helper()
	root := repoRoot(t)
	dir := t.TempDir()
	binDir := filepath.Join(dir, "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	e := &e2eEnv{
		t: t, root: root, dir: dir, dataDir: filepath.Join(dir, "data"), xdg: filepath.Join(dir, "xdg"),
		tsLog: filepath.Join(dir, "teamserver.log"), whLog: filepath.Join(dir, "workhorse.log"),
	}
	e.teamserver = buildBinary(t, root, binDir, "./cmd/teamserver", "teamserver")
	e.c2ctl = buildBinary(t, root, binDir, "./cmd/c2ctl", "c2ctl")
	e.workhorse = buildBinary(t, root, binDir, "./implant/workhorse", "workhorse")
	e.adminAddr = "127.0.0.1:" + itoa(freePort(t))
	e.implantAddr = "127.0.0.1:" + itoa(freePort(t))

	var whCmd *exec.Cmd
	t.Cleanup(func() {
		m3Kill(whCmd)
		e.stopTeamserver()
		if t.Failed() {
			for _, f := range []string{e.tsLog, e.whLog} {
				if b, err := os.ReadFile(f); err == nil {
					t.Logf("log %s:\n%s", f, b)
				}
			}
		}
	})
	e.startTeamserver()
	e.login()

	listenerArgs := []string{"listener", "create", "--name", name, "--url", "http://" + e.implantAddr, "--vrf", "vrf-" + name}
	for _, scope := range testScopes() {
		listenerArgs = append(listenerArgs, "--scope", scope)
	}
	listenerID := strings.Fields(e.mustCtl(listenerArgs...))[1]

	implantCfg := filepath.Join(dir, "implant.json")
	e.mustCtl("implant", "enroll", "--listener", listenerID, "--name", name+"-implant",
		"--out", implantCfg, "--sleep", "1", "--jitter", "10", "--max-concurrent", "4")
	whLog, err := os.OpenFile(e.whLog, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	whCmd = exec.Command(e.workhorse, "-config", implantCfg)
	whCmd.Stdout = whLog
	whCmd.Stderr = whLog
	if err := whCmd.Start(); err != nil {
		t.Fatalf("start workhorse: %v", err)
	}
	sessionID := e.waitForNewSession()
	return e, sessionID
}

func m8ReleaseFIFO(t *testing.T, fifo string) {
	t.Helper()
	type openResult struct {
		f   *os.File
		err error
	}
	ch := make(chan openResult, 1)
	go func() {
		f, err := os.OpenFile(fifo, os.O_WRONLY, 0)
		ch <- openResult{f: f, err: err}
	}()
	select {
	case res := <-ch:
		if res.err != nil {
			t.Fatalf("open fifo writer: %v", res.err)
		}
		_, _ = res.f.Write([]byte("x"))
		_ = res.f.Close()
	case <-time.After(15 * time.Second):
		t.Fatal("implant never opened the fifo for reading")
	}
}

// TestM8ConcurrentTasksKeepBeaconResponsive proves that a blocking capability
// no longer stalls the poll loop: while linux.cat is blocked on a FIFO, a
// second task (linux.whoami) is still dispatched and completed, and cancelling
// the blocked task cancels the running capability (CANCELLED_ON_TARGET).
func TestM8ConcurrentTasksKeepBeaconResponsive(t *testing.T) {
	if testing.Short() {
		t.Skip("M8 implant runtime e2e skipped in -short")
	}
	e, sessionID := m8StartEnv(t, "m8-rt")

	fifo := filepath.Join(e.dir, "block.fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	catOut := e.mustCtl("run", sessionID, "linux.cat", "--param", "path="+fifo)
	catTask := m4ParseTaskID(t, catOut)
	m4WaitTaskContains(t, e, catTask, "DISPATCHED", 20*time.Second)

	// The poll loop must stay alive while the cat task is blocked: a second
	// task submitted to the same session completes promptly.
	whoOut := e.mustCtl("run", sessionID, "linux.whoami")
	whoTask := m4ParseTaskID(t, whoOut)
	whoDetail := m4WaitTaskContains(t, e, whoTask, "COMMITTED", 20*time.Second)
	if !strings.Contains(whoDetail, "username") {
		t.Fatalf("whoami result missing username:\n%s", whoDetail)
	}

	// The blocked task is still in flight (not completed by the second task).
	catDetail := e.mustCtl("task", "get", catTask)
	if !strings.Contains(catDetail, "DISPATCHED") && !strings.Contains(catDetail, "RUNNING") {
		t.Fatalf("blocked task should still be in flight:\n%s", catDetail)
	}

	cancelOut := e.mustCtl("task", "cancel", catTask, "--reason", "runtime cancels running task")
	if !strings.Contains(cancelOut, "CANCEL_REQUESTED") {
		t.Fatalf("cancel did not enter CANCEL_REQUESTED:\n%s", cancelOut)
	}
	m4WaitTaskContains(t, e, catTask, "CANCELLED_ON_TARGET", 20*time.Second)

	// Release the abandoned read so the worker goroutine can exit.
	m8ReleaseFIFO(t, fifo)
}

// TestM8CapabilityPackV1 exercises the new M8-2 capabilities end-to-end on a
// real Workhorse: netstat, users, env, sysinfo, hash and exec (the latter with
// HITL approval because high-noise capabilities require it).
func TestM8CapabilityPackV1(t *testing.T) {
	if testing.Short() {
		t.Skip("M8 capability pack e2e skipped in -short")
	}
	e, sessionID := m8StartEnv(t, "m8-cap")

	// linux.hash: verify the digest of a known file on the target.
	payload := []byte("m8-capability-pack-payload")
	hashPath := filepath.Join(e.dir, "hash-target.txt")
	if err := os.WriteFile(hashPath, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	hashOut := e.mustCtl("run", sessionID, "linux.hash", "--param", "path="+hashPath)
	hashTask := m4ParseTaskID(t, hashOut)
	hashDetail := m4WaitTaskContains(t, e, hashTask, "COMMITTED", 20*time.Second)
	if want := m8SHA256Hex(payload); !strings.Contains(strings.ToLower(hashDetail), want) {
		t.Fatalf("hash result missing digest %s:\n%s", want, hashDetail)
	}

	// Read-only recon capabilities complete without approval.
	for _, tc := range []struct {
		capability string
		want       []string
	}{
		{"linux.env", []string{"vars", "name"}},
		{"linux.users", []string{"users", "username"}},
		{"linux.sysinfo", []string{"hostname", "os_family"}},
		{"linux.netstat", []string{"connections", "protocol"}},
	} {
		out := e.mustCtl("run", sessionID, tc.capability)
		taskID := m4ParseTaskID(t, out)
		detail := m4WaitTaskContains(t, e, taskID, "COMMITTED", 20*time.Second)
		for _, want := range tc.want {
			if !strings.Contains(detail, want) {
				t.Fatalf("%s result missing %q:\n%s", tc.capability, want, detail)
			}
		}
	}

	// linux.exec is high-noise: it lands in PENDING_APPROVAL, then runs after
	// explicit human approval and captures stdout/exit code.
	execOut := e.mustCtl("run", sessionID, "linux.exec", "--params-json", `{"argv":["/bin/echo","m8-exec-ok"]}`)
	if !strings.Contains(execOut, "PENDING_APPROVAL") {
		t.Fatalf("linux.exec should require HITL approval:\n%s", execOut)
	}
	execTask := m4ParseTaskID(t, execOut)
	approveOut := e.mustCtl("approvals", "approve", execTask, "--reason", "m8 exec reviewed")
	if !strings.Contains(approveOut, "QUEUED") {
		t.Fatalf("approval did not queue exec task:\n%s", approveOut)
	}
	execDetail := m4WaitTaskContains(t, e, execTask, "COMMITTED", 20*time.Second)
	if !strings.Contains(execDetail, "m8-exec-ok") || !strings.Contains(execDetail, `"exit_code": 0`) {
		t.Fatalf("exec result missing output/exit code:\n%s", execDetail)
	}
}
