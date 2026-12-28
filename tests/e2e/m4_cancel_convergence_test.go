//go:build linux

package e2e

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestM4CancelAfterDispatchConverges verifies cross-end cancellation
// convergence for a task that is already running on a real Workhorse: the
// implant polls while the capability is blocked, receives CancelTask,
// cooperatively cancels the running capability and replies TaskCancelled, so
// the task converges to CANCELLED_ON_TARGET. Releasing the blocked FIFO
// afterwards must not move the terminal state. A blocking FIFO read holds the
// capability deterministically.
func TestM4CancelAfterDispatchConverges(t *testing.T) {
	if testing.Short() {
		t.Skip("M4 cancel convergence e2e skipped in -short")
	}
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

	listenerArgs := []string{"listener", "create", "--name", "m4-cancel", "--url", "http://" + e.implantAddr, "--vrf", "vrf-cancel"}
	for _, scope := range testScopes() {
		listenerArgs = append(listenerArgs, "--scope", scope)
	}
	listenerID := strings.Fields(e.mustCtl(listenerArgs...))[1]

	implantCfg := filepath.Join(dir, "implant.json")
	e.mustCtl("implant", "enroll", "--listener", listenerID, "--name", "cancel-implant",
		"--out", implantCfg, "--sleep", "1", "--jitter", "10")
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

	// Opening a FIFO for reading blocks until a writer appears, which holds
	// linux.cat comfortably inside the running task.
	fifo := filepath.Join(dir, "hold.fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	runOut := e.mustCtl("run", sessionID, "linux.cat", "--param", "path="+fifo)
	taskID := m4ParseTaskID(t, runOut)
	m4WaitTaskContains(t, e, taskID, "DISPATCHED", 20*time.Second)

	cancelOut := e.mustCtl("task", "cancel", taskID, "--reason", "cancel while capability is running")
	if !strings.Contains(cancelOut, "CANCEL_REQUESTED") {
		t.Fatalf("cancel of dispatched task did not enter CANCEL_REQUESTED:\n%s", cancelOut)
	}
	m4WaitTaskContains(t, e, taskID, "CANCELLED_ON_TARGET", 20*time.Second)

	// Release the abandoned blocking read. Even after the capability finishes
	// in the background, the terminal state must stay CANCELLED_ON_TARGET.
	opened := make(chan *os.File, 1)
	openErr := make(chan error, 1)
	go func() {
		f, err := os.OpenFile(fifo, os.O_WRONLY, 0)
		if err != nil {
			openErr <- err
			return
		}
		opened <- f
	}()
	select {
	case writer := <-opened:
		_, _ = writer.Write([]byte("x"))
		_ = writer.Close()
	case err := <-openErr:
		t.Fatalf("open fifo writer: %v", err)
	case <-time.After(15 * time.Second):
		t.Fatal("implant never opened the fifo for reading")
	}
	time.Sleep(1500 * time.Millisecond)
	final := e.mustCtl("task", "get", taskID)
	if !strings.Contains(final, "CANCELLED_ON_TARGET") || strings.Contains(final, "COMPLETED_AFTER_CANCEL") {
		t.Fatalf("terminal state changed after late capability finish:\n%s", final)
	}
}
