package e2e

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestM2WindowsNamedPipeP2P verifies the SMB Named Pipe P2P transport on
// Windows: the parent listens on \\.\pipe\<name>, the child speaks HTTP over
// the named pipe, and the parent relays those requests over L3 RELAY frames.
func TestM2WindowsNamedPipeP2P(t *testing.T) {
	if testing.Short() {
		t.Skip("Windows named pipe e2e skipped in -short")
	}
	root := repoRoot(t)
	wineScript := wineLauncher(t, root)

	dir := t.TempDir()
	binDir := filepath.Join(dir, "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	e := &e2eEnv{
		t: t, root: root, dir: dir, dataDir: filepath.Join(dir, "data"), xdg: filepath.Join(dir, "xdg"),
		tsLog: filepath.Join(dir, "teamserver.log"), whLog: filepath.Join(dir, "pipe-parent.log"),
	}
	e.teamserver = buildBinary(t, root, binDir, "./cmd/teamserver", "teamserver")
	e.c2ctl = buildBinary(t, root, binDir, "./cmd/c2ctl", "c2ctl")
	e.adminAddr = "127.0.0.1:" + itoa(freePort(t))
	e.implantAddr = "127.0.0.1:" + itoa(freePort(t))

	var procs []*exec.Cmd
	t.Cleanup(func() {
		for _, p := range procs {
			if p != nil && p.Process != nil {
				_ = p.Process.Kill()
				_, _ = p.Process.Wait()
			}
		}
		e.stopTeamserver()
		if t.Failed() {
			for _, f := range []string{e.tsLog, e.whLog, filepath.Join(dir, "pipe-child.log")} {
				if b, err := os.ReadFile(f); err == nil {
					t.Logf("log %s:\n%s", f, b)
				}
			}
		}
	})
	e.startTeamserver()
	e.login()

	listenerOut := e.mustCtl("listener", "create", "--name", "winkpipe",
		"--url", "http://"+e.implantAddr, "--vrf", "vrf-pipe", "--scope", "0.0.0.0/0")
	listenerID := strings.Fields(listenerOut)[1]
	killDate := time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339)

	parentExe := filepath.Join(dir, "pipe-parent.exe")
	parentArgs := []string{"build", "--listener", listenerID, "--out", parentExe,
		"--source", root, "--goos", "windows", "--goarch", "amd64",
		"--sleep", "1", "--jitter", "10", "--kill-date", killDate}
	parentArgs = append(parentArgs, rustCrossTargetArgs("windows", "amd64")...)
	if out := e.mustCtl(parentArgs...); !strings.Contains(out, "payload ") {
		t.Fatalf("build parent: %s", out)
	}
	parentLog, err := os.OpenFile(e.whLog, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	parent := exec.Command(wineScript, parentExe)
	parent.Stdout = parentLog
	parent.Stderr = parentLog
	if err := parent.Start(); err != nil {
		t.Fatalf("start parent wine: %v", err)
	}
	procs = append(procs, parent)
	parentSession := e.waitForNewSession()

	pipeName := fmt.Sprintf("cs-m2-pipe-%d", time.Now().UnixNano()%1_000_000)
	pipePath := `\\.\pipe\` + pipeName
	p2pOut := e.mustCtl("run", parentSession, "linux.p2p_listen",
		"--param", "listen="+pipePath, "--param", "transport=smb", "--wait", "--timeout", "30s")
	if !strings.Contains(p2pOut, "COMMITTED") || !strings.Contains(p2pOut, "smb-named-pipe") {
		t.Fatalf("named pipe listen failed:\n%s", p2pOut)
	}

	childExe := filepath.Join(dir, "pipe-child.exe")
	childArgs := []string{"build", "--listener", listenerID, "--out", childExe,
		"--source", root, "--goos", "windows", "--goarch", "amd64",
		"--server-url", "pipe://"+pipeName, "--sleep", "1", "--jitter", "10", "--kill-date", killDate}
	childArgs = append(childArgs, rustCrossTargetArgs("windows", "amd64")...)
	if out := e.mustCtl(childArgs...); !strings.Contains(out, "payload ") {
		t.Fatalf("build child: %s", out)
	}
	childLogPath := filepath.Join(dir, "pipe-child.log")
	childLog, err := os.OpenFile(childLogPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	child := exec.Command(wineScript, childExe)
	child.Stdout = childLog
	child.Stderr = childLog
	if err := child.Start(); err != nil {
		t.Fatalf("start child wine: %v", err)
	}
	procs = append(procs, child)
	childSession := e.waitForNewSession(parentSession)
	out := e.mustCtl("run", childSession, "linux.whoami", "--wait", "--timeout", "30s")
	if !strings.Contains(out, "COMMITTED") || !strings.Contains(out, `"username"`) {
		t.Fatalf("named-pipe child task failed:\n%s", out)
	}
}
