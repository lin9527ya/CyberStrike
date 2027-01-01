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

func lifecycleWaitFor(t *testing.T, timeout time.Duration, desc string, fn func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if fn() {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", desc)
}

func lifecycleSessionState(out, sessionID string) string {
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == sessionID {
			return fields[1]
		}
	}
	return ""
}

func lifecycleLeaseLine(out, sessionID string) string {
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) > 0 && fields[0] == sessionID {
			return line
		}
	}
	return ""
}

// TestM4LifecycleReconcileOfflineRecoveryAndLostConvergence verifies that a
// paused P2P parent causes time-driven offline state for the parent and child,
// background lease expiry, resumable queued work after reconnect, and terminal
// orphan convergence plus lease reclaim after the lost threshold.
func TestM4LifecycleReconcileOfflineRecoveryAndLostConvergence(t *testing.T) {
	if testing.Short() {
		t.Skip("M4 lifecycle reconciliation e2e skipped in -short")
	}
	root := repoRoot(t)
	dir := t.TempDir()
	binDir := filepath.Join(dir, "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	e := &e2eEnv{
		t: t, root: root, dir: dir, dataDir: filepath.Join(dir, "data"), xdg: filepath.Join(dir, "xdg"),
		tsLog: filepath.Join(dir, "teamserver.log"), whLog: filepath.Join(dir, "parent.log"),
		tsExtraArgs: []string{
			"--reconcile-interval", "200ms",
			"--session-offline-grace", "500ms",
			"--session-lost-grace", "8s",
		},
	}
	e.teamserver = buildBinary(t, root, binDir, "./cmd/teamserver", "teamserver")
	e.c2ctl = buildBinary(t, root, binDir, "./cmd/c2ctl", "c2ctl")
	e.workhorse = buildBinary(t, root, binDir, "./implant/workhorse", "workhorse")
	e.adminAddr = "127.0.0.1:" + itoa(freePort(t))
	e.implantAddr = "127.0.0.1:" + itoa(freePort(t))

	var procs []*exec.Cmd
	t.Cleanup(func() {
		for _, p := range procs {
			if p != nil && p.Process != nil {
				_ = p.Process.Signal(syscall.SIGCONT)
			}
			m3Kill(p)
		}
		e.stopTeamserver()
		if t.Failed() {
			for _, f := range []string{e.tsLog, e.whLog, filepath.Join(dir, "child.log")} {
				if b, err := os.ReadFile(f); err == nil {
					t.Logf("log %s:\n%s", f, b)
				}
			}
		}
	})
	e.startTeamserver()
	e.login()

	listenerArgs := []string{"listener", "create", "--name", "m4-lifecycle", "--url", "http://" + e.implantAddr, "--vrf", "vrf-lifecycle"}
	for _, scope := range testScopes() {
		listenerArgs = append(listenerArgs, "--scope", scope)
	}
	listenerID := strings.Fields(e.mustCtl(listenerArgs...))[1]

	parentCfg := filepath.Join(dir, "parent.json")
	e.mustCtl("implant", "enroll", "--listener", listenerID, "--name", "lifecycle-parent",
		"--out", parentCfg, "--sleep", "1", "--jitter", "10")
	parentLog, err := os.OpenFile(e.whLog, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	parentCmd := exec.Command(e.workhorse, "-config", parentCfg)
	parentCmd.Stdout = parentLog
	parentCmd.Stderr = parentLog
	if err := parentCmd.Start(); err != nil {
		t.Fatalf("start parent: %v", err)
	}
	procs = append(procs, parentCmd)
	parentSession := e.waitForNewSession("")

	relayAddr := "127.0.0.1:" + itoa(freePort(t))
	relayOut := e.mustCtl("run", parentSession, "linux.p2p_listen",
		"--param", "listen="+relayAddr, "--param", "transport=relay", "--wait", "--timeout", "30s")
	if !strings.Contains(relayOut, "COMMITTED") || !strings.Contains(relayOut, "l3-relay") {
		t.Fatalf("L3 relay listen failed:\n%s", relayOut)
	}

	childExe := filepath.Join(dir, "child")
	killDate := time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339)
	childBuild := e.mustCtl("build", "--implant-lang", "go", "--listener", listenerID, "--out", childExe,
		"--source", root, "--server-url", "http://"+relayAddr,
		"--sleep", "1", "--jitter", "10", "--kill-date", killDate)
	parseBuildOutput(t, childBuild)
	childLog, err := os.OpenFile(filepath.Join(dir, "child.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	childCmd := exec.Command(childExe)
	childCmd.Stdout = childLog
	childCmd.Stderr = childLog
	if err := childCmd.Start(); err != nil {
		t.Fatalf("start child: %v", err)
	}
	procs = append(procs, childCmd)
	childSession := e.waitForNewSession(parentSession)

	// A short parent lease must expire in the background while the parent is
	// frozen, without any lease RPC from the test during the offline window.
	if out := e.mustCtl("lease", "acquire", parentSession, "--mode", "exclusive", "--ttl", "1s"); !strings.Contains(out, "LEASE_MODE_EXCLUSIVE_MUTATE") {
		t.Fatalf("acquire parent lease failed:\n%s", out)
	}
	if err := parentCmd.Process.Signal(syscall.SIGSTOP); err != nil {
		t.Fatalf("pause parent: %v", err)
	}
	lifecycleWaitFor(t, 10*time.Second, "parent and child SUSPENDED_OFFLINE", func() bool {
		out, err := e.ctl("sessions", "ls")
		if err != nil {
			return false
		}
		return lifecycleSessionState(out, parentSession) == "SUSPENDED_OFFLINE" &&
			lifecycleSessionState(out, childSession) == "SUSPENDED_OFFLINE"
	})
	lifecycleWaitFor(t, 8*time.Second, "parent exclusive lease to expire in background", func() bool {
		out, err := e.ctl("lease", "list")
		if err != nil {
			return false
		}
		line := lifecycleLeaseLine(out, parentSession)
		return line != "" && strings.Contains(line, "LEASE_MODE_FREE")
	})
	lifecycleWaitFor(t, 8*time.Second, "background lease.expired event", func() bool {
		out, err := e.ctl("events", "--limit", "500")
		return err == nil && strings.Contains(out, "lease.expired")
	})

	runOut := e.mustCtl("run", childSession, "linux.whoami")
	task1, _ := parseRunHeader(t, runOut)
	if !strings.Contains(runOut, "TASK_STATE_QUEUED") {
		t.Fatalf("expected queued offline child task, got:\n%s", runOut)
	}
	time.Sleep(800 * time.Millisecond)
	if out := e.mustCtl("task", "get", task1); !strings.Contains(out, "TASK_STATE_QUEUED") {
		t.Fatalf("task dispatched while parent was offline:\n%s", out)
	}

	if err := parentCmd.Process.Signal(syscall.SIGCONT); err != nil {
		t.Fatalf("resume parent: %v", err)
	}
	lifecycleWaitFor(t, 15*time.Second, "child ONLINE after parent resume", func() bool {
		out, err := e.ctl("sessions", "ls")
		return err == nil && lifecycleSessionState(out, childSession) == "ONLINE"
	})
	lifecycleWaitFor(t, 20*time.Second, "queued child task commits after recovery", func() bool {
		out, err := e.ctl("task", "get", task1)
		return err == nil && strings.Contains(out, "TASK_STATE_COMMITTED")
	})
	eventsOut := e.mustCtl("events", "--limit", "500")
	for _, want := range []string{"session.offline", "session.resumed"} {
		if !strings.Contains(eventsOut, want) {
			t.Fatalf("events missing %q:\n%s", want, eventsOut)
		}
	}

	// Round two: stay offline past the lost threshold. A queued task must be
	// cancelled locally and an active exclusive lease reclaimed with fencing.
	if err := parentCmd.Process.Signal(syscall.SIGSTOP); err != nil {
		t.Fatalf("pause parent again: %v", err)
	}
	lifecycleWaitFor(t, 10*time.Second, "parent and child offline for lost-threshold round", func() bool {
		out, err := e.ctl("sessions", "ls")
		if err != nil {
			return false
		}
		return lifecycleSessionState(out, parentSession) == "SUSPENDED_OFFLINE" &&
			lifecycleSessionState(out, childSession) == "SUSPENDED_OFFLINE"
	})
	runOut2 := e.mustCtl("run", childSession, "linux.whoami")
	task2, _ := parseRunHeader(t, runOut2)
	if !strings.Contains(runOut2, "TASK_STATE_QUEUED") {
		t.Fatalf("expected queued task before lost threshold, got:\n%s", runOut2)
	}
	if out := e.mustCtl("lease", "acquire", childSession, "--mode", "exclusive", "--ttl", "2m"); !strings.Contains(out, "LEASE_MODE_EXCLUSIVE_MUTATE") {
		t.Fatalf("acquire child lease failed:\n%s", out)
	}
	lifecycleWaitFor(t, 25*time.Second, "child lease reclaimed after lost threshold", func() bool {
		out, err := e.ctl("lease", "list")
		if err != nil {
			return false
		}
		line := lifecycleLeaseLine(out, childSession)
		return line != "" && strings.Contains(line, "LEASE_MODE_FREE")
	})
	lifecycleWaitFor(t, 10*time.Second, "queued child task locally cancelled on session lost", func() bool {
		out, err := e.ctl("task", "get", task2)
		return err == nil && strings.Contains(out, "TASK_STATE_CANCELLED_LOCAL")
	})
	diagOut := e.mustCtl("diagnose", "--session", childSession)
	if !strings.Contains(diagOut, "transport.session_lost") {
		t.Fatalf("diagnose did not expose session-lost layer:\n%s", diagOut)
	}
	eventsOut = e.mustCtl("events", "--limit", "500")
	for _, want := range []string{"session.lost", "lease.reclaimed"} {
		if !strings.Contains(eventsOut, want) {
			t.Fatalf("events missing %q after lost convergence:\n%s", want, eventsOut)
		}
	}

	// Reconnect after loss makes the session usable again but must not
	// resurrect the already terminal queued task.
	if err := parentCmd.Process.Signal(syscall.SIGCONT); err != nil {
		t.Fatalf("resume parent after lost: %v", err)
	}
	lifecycleWaitFor(t, 15*time.Second, "child ONLINE after loss recovery", func() bool {
		out, err := e.ctl("sessions", "ls")
		return err == nil && lifecycleSessionState(out, childSession) == "ONLINE"
	})
	if out := e.mustCtl("task", "get", task2); !strings.Contains(out, "TASK_STATE_CANCELLED_LOCAL") {
		t.Fatalf("loss recovery resurrected terminal task:\n%s", out)
	}
}
