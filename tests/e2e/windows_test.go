package e2e

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func wineLauncher(t *testing.T, root string) string {
	t.Helper()
	script := filepath.Join(root, "scripts", "wine-local.sh")
	if _, err := os.Stat(script); err != nil {
		t.Skip("local Wine launcher not installed")
	}
	wineRoot := os.Getenv("CYBERSTRIKE_WINE_ROOT")
	if wineRoot == "" {
		wineRoot = filepath.Join(os.Getenv("HOME"), ".local", "share", "cyberstrike", "wine-root")
	}
	wine := filepath.Join(wineRoot, "usr", "lib", "x86_64-linux-gnu", "wine", "wine")
	if _, err := os.Stat(wine); err != nil {
		t.Skip("local Wine runtime not installed")
	}
	return script
}

func TestWindowsGhostBOF(t *testing.T) {
	if testing.Short() {
		t.Skip("Windows Wine e2e skipped in -short")
	}
	root := repoRoot(t)
	wineScript := wineLauncher(t, root)

	dir := t.TempDir()
	binDir := filepath.Join(dir, "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	e := &e2eEnv{
		t: t, root: root, dir: dir,
		dataDir: filepath.Join(dir, "data"), xdg: filepath.Join(dir, "xdg"),
		tsLog: filepath.Join(dir, "teamserver.log"), whLog: filepath.Join(dir, "windows-ghost.log"),
	}
	e.teamserver = buildBinary(t, root, binDir, "./cmd/teamserver", "teamserver")
	e.c2ctl = buildBinary(t, root, binDir, "./cmd/c2ctl", "c2ctl")
	e.adminAddr = "127.0.0.1:" + itoa(freePort(t))
	e.implantAddr = "127.0.0.1:" + itoa(freePort(t))

	var wineCmd *exec.Cmd
	t.Cleanup(func() {
		if wineCmd != nil && wineCmd.Process != nil {
			_ = wineCmd.Process.Kill()
			_, _ = wineCmd.Process.Wait()
		}
		e.stopTeamserver()
		if t.Failed() {
			if b, err := os.ReadFile(e.tsLog); err == nil {
				t.Logf("teamserver log:\n%s", b)
			}
			if b, err := os.ReadFile(e.whLog); err == nil {
				t.Logf("windows ghost/wine log:\n%s", b)
			}
		}
	})

	e.startTeamserver()
	e.login()

	// Lab-only wide scope: Wine's reported IPv4 set may differ from the host.
	listenerOut := e.mustCtl("listener", "create", "--name", "winlab",
		"--url", "http://"+e.implantAddr, "--vrf", "vrf-win", "--scope", "0.0.0.0/0")
	fields := strings.Fields(listenerOut)
	if len(fields) < 2 || fields[0] != "listener" {
		t.Fatalf("unexpected listener output: %q", listenerOut)
	}
	listenerID := fields[1]

	exePath := filepath.Join(dir, "ghost-windows.exe")
	buildArgs := []string{"build", "--listener", listenerID, "--out", exePath,
		"--source", root, "--goos", "windows", "--goarch", "amd64", "--ghost",
		"--sleep", "1", "--jitter", "10",
		"--kill-date", time.Now().UTC().Add(24*time.Hour).Format(time.RFC3339)}
	buildArgs = append(buildArgs, rustCrossTargetArgs("windows", "amd64")...)
	buildOut := e.mustCtl(buildArgs...)
	parseBuildOutput(t, buildOut)

	logFile, err := os.OpenFile(e.whLog, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	wineCmd = exec.Command(wineScript, exePath)
	wineCmd.Stdout = logFile
	wineCmd.Stderr = logFile
	if err := wineCmd.Start(); err != nil {
		t.Fatalf("start Windows ghost under Wine: %v", err)
	}
	sessionID := e.waitForNewSession()

	whoOut := e.mustCtl("run", sessionID, "linux.whoami", "--wait", "--timeout", "30s")
	if !strings.Contains(whoOut, "COMMITTED") || !strings.Contains(whoOut, `"username"`) {
		t.Fatalf("Windows whoami failed:\n%s", whoOut)
	}
	lsOut := e.mustCtl("run", sessionID, "linux.ls", "--param", `path=C:\windows`, "--wait", "--timeout", "30s")
	if !strings.Contains(lsOut, "COMMITTED") || !strings.Contains(lsOut, `"entries"`) {
		t.Fatalf("Windows ls failed:\n%s", lsOut)
	}
	psOut := e.mustCtl("run", sessionID, "linux.ps", "--wait", "--timeout", "30s")
	if !strings.Contains(psOut, "COMMITTED") {
		t.Fatalf("Windows ps failed:\n%s", psOut)
	}

	bofOut := e.mustCtl("bof", sessionID,
		filepath.Join(root, "tests", "e2e", "testdata", "bof_beacon_demo.o"),
		"--arg", "z:world", "--arg", "i:42", "--arg", "S:7", "--force")
	for _, want := range []string{
		"hello world 42 pid=", "fmt:42", "raw-output",
		"short=7 rem=0 kv=1042 gone=0 admin=", `spawn=C:\Windows\System32\rundll32.exe`,
	} {
		if !strings.Contains(bofOut, want) {
			t.Fatalf("Beacon API BOF output missing %q:\n%s", want, bofOut)
		}
	}
}

func itoa(v int) string {
	if v == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	neg := v < 0
	if neg {
		v = -v
	}
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}
