package e2e

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestM4P2PTopologyAndCascadeCancel verifies that a child checking in through
// its parent's L3 relay is recorded with parent_session_id, and that
// CancelSessionTasks cascades from the parent session into the child subtree
// while leaving out-of-subtree sessions untouched.
func TestM4P2PTopologyAndCascadeCancel(t *testing.T) {
	if testing.Short() {
		t.Skip("M4 P2P topology e2e skipped in -short")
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
	}
	e.teamserver = buildBinary(t, root, binDir, "./cmd/teamserver", "teamserver")
	e.c2ctl = buildBinary(t, root, binDir, "./cmd/c2ctl", "c2ctl")
	e.workhorse = buildBinary(t, root, binDir, "./implant/workhorse", "workhorse")
	e.adminAddr = "127.0.0.1:" + itoa(freePort(t))
	e.implantAddr = "127.0.0.1:" + itoa(freePort(t))

	var procs []*exec.Cmd
	t.Cleanup(func() {
		for _, p := range procs {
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

	listenerArgs := []string{"listener", "create", "--name", "m4-p2p", "--url", "http://" + e.implantAddr, "--vrf", "vrf-p2p"}
	for _, scope := range testScopes() {
		listenerArgs = append(listenerArgs, "--scope", scope)
	}
	listenerID := strings.Fields(e.mustCtl(listenerArgs...))[1]

	parentCfg := filepath.Join(dir, "parent.json")
	e.mustCtl("implant", "enroll", "--listener", listenerID, "--name", "parent",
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
	parentSession := e.waitForNewSession()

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
		"--sleep", "30", "--jitter", "0", "--kill-date", killDate)
	parseBuildOutput(t, childBuild)
	childLogPath := filepath.Join(dir, "child.log")
	childLog, err := os.OpenFile(childLogPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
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

	// Sessions listing must expose the P2P parent link; the child was checked
	// in through the parent's L3 RELAY channel.
	sessionsOut := e.mustCtl("sessions", "ls")
	foundParent := false
	for _, line := range strings.Split(sessionsOut, "\n") {
		fields := strings.Fields(line)
		if len(fields) > 0 && fields[0] == childSession {
			if !strings.Contains(line, parentSession) {
				t.Fatalf("child session row missing parent %s:\n%s", parentSession, line)
			}
			foundParent = true
		}
	}
	if !foundParent {
		t.Fatalf("child session %s missing from sessions list:\n%s", childSession, sessionsOut)
	}

	// Child sleeps 30s after check-in, so the task stays QUEUED until cancel.
	runOut := e.mustCtl("run", childSession, "linux.whoami")
	taskID, _ := parseRunHeader(t, runOut)
	if !strings.Contains(runOut, "TASK_STATE_QUEUED") {
		t.Fatalf("expected queued child task, got:\n%s", runOut)
	}

	// Non-cascade cancel targets only the parent session.
	rootOnly := e.mustCtl("sessions", "cancel-tasks", parentSession,
		"--cascade=false", "--reason", "root-only")
	if strings.Contains(rootOnly, childSession) || !strings.Contains(rootOnly, "no active tasks") {
		t.Fatalf("non-cascade cancel unexpectedly touched child:\n%s", rootOnly)
	}
	if out := e.mustCtl("task", "get", taskID); !strings.Contains(out, "TASK_STATE_QUEUED") {
		t.Fatalf("child task changed after non-cascade cancel:\n%s", out)
	}

	// Cascade cancel reaches the descendant session and marks the queued task
	// CANCELLED_LOCAL with a root-first deterministic session list.
	cascadeOut := e.mustCtl("sessions", "cancel-tasks", parentSession,
		"--cascade", "--reason", "e2e-cascade")
	firstLine := strings.Split(strings.TrimSpace(cascadeOut), "\n")[0]
	if !strings.Contains(firstLine, parentSession) || !strings.Contains(firstLine, childSession) {
		t.Fatalf("cascade cancel session list missing root/child:\n%s", cascadeOut)
	}
	if !strings.Contains(cascadeOut, taskID) || !strings.Contains(cascadeOut, "CANCELLED_LOCAL") {
		t.Fatalf("cascade cancel did not cancel child task:\n%s", cascadeOut)
	}
	if out := e.mustCtl("task", "get", taskID); !strings.Contains(out, "TASK_STATE_CANCELLED_LOCAL") {
		t.Fatalf("child task not terminal after cascade cancel:\n%s", out)
	}
	// The child session itself remains online and its audit trail records the
	// cascade action.
	if out := e.mustCtl("sessions", "ls"); !strings.Contains(out, childSession) {
		t.Fatalf("child session disappeared after cascade cancel:\n%s", out)
	}
	if out := e.mustCtl("events", "--limit", "500"); !strings.Contains(out, "CANCELLED_LOCAL") {
		t.Fatalf("cascade cancel state event missing:\n%s", out)
	}
}
