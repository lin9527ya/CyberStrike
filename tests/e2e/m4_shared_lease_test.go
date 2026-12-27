package e2e

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestM4SharedReadLeases verifies multiple concurrent SHARED_READ lease
// holders, per-holder fencing tokens, holder-only read-task admission,
// independent renew/release, and return to FREE when the last holder leaves.
func TestM4SharedReadLeases(t *testing.T) {
	if testing.Short() {
		t.Skip("M4 shared lease e2e skipped in -short")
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

	var workerCmd *exec.Cmd
	t.Cleanup(func() {
		if workerCmd != nil {
			m3Kill(workerCmd)
		}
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

	listenerArgs := []string{"listener", "create", "--name", "m4-shared", "--url", "http://" + e.implantAddr, "--vrf", "vrf-shared"}
	for _, scope := range testScopes() {
		listenerArgs = append(listenerArgs, "--scope", scope)
	}
	listenerID := strings.Fields(e.mustCtl(listenerArgs...))[1]
	cfgPath := filepath.Join(dir, "workhorse.json")
	e.mustCtl("implant", "enroll", "--listener", listenerID, "--name", "shared-worker",
		"--out", cfgPath, "--sleep", "1", "--jitter", "10")
	whLog, err := os.OpenFile(e.whLog, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	workerCmd = exec.Command(e.workhorse, "-config", cfgPath)
	workerCmd.Stdout = whLog
	workerCmd.Stderr = whLog
	if err := workerCmd.Start(); err != nil {
		t.Fatalf("start worker: %v", err)
	}
	sessionID := e.waitForNewSession()

	loginClient := func(name string) string {
		t.Helper()
		xdg := filepath.Join(dir, "xdg-"+name)
		out, err := m3RunCtlXDG(e, xdg, "login", "--server", e.adminAddr,
			"--token", "e2e-operator-token", "--name", name)
		if err != nil {
			t.Fatalf("login %s: %v\n%s", name, err, out)
		}
		return xdg
	}
	run := func(xdg string, args ...string) (string, error) {
		return m3RunCtlXDG(e, xdg, args...)
	}
	must := func(xdg string, args ...string) string {
		t.Helper()
		out, err := run(xdg, args...)
		if err != nil {
			t.Fatalf("c2ctl %s failed: %v\n%s", strings.Join(args, " "), err, out)
		}
		return out
	}
	readerA := loginClient("reader-a")
	readerB := loginClient("reader-b")
	readerC := loginClient("reader-c")

	outA := must(readerA, "lease", "acquire", sessionID, "--mode", "shared", "--ttl", "2m")
	tokenA := m4ParseToken(t, outA)
	if !strings.Contains(outA, "LEASE_MODE_SHARED_READ") || !strings.Contains(outA, "holder=reader-a") {
		t.Fatalf("reader A shared acquire unexpected:\n%s", outA)
	}
	outB := must(readerB, "lease", "acquire", sessionID, "--mode", "shared", "--ttl", "2m")
	tokenB := m4ParseToken(t, outB)
	if tokenB <= tokenA || !strings.Contains(outB, "holder=reader-b") {
		t.Fatalf("reader B shared acquire unexpected (A=%d B=%d):\n%s", tokenA, tokenB, outB)
	}
	listOut := must(readerA, "lease", "list")
	if !strings.Contains(listOut, "LEASE_MODE_SHARED_READ") || !strings.Contains(listOut, "holders=reader-a,reader-b") {
		t.Fatalf("lease list missing shared holders:\n%s", listOut)
	}

	// Both holders may run read tasks with their own fencing token.
	for _, tc := range []struct {
		xdg   string
		token uint64
		name  string
	}{{readerA, tokenA, "reader-a"}, {readerB, tokenB, "reader-b"}} {
		out := must(tc.xdg, "run", sessionID, "linux.whoami", "--fencing-token", strconv.FormatUint(tc.token, 10),
			"--wait", "--timeout", "30s")
		if !strings.Contains(out, "COMMITTED") {
			t.Fatalf("%s shared read task failed:\n%s", tc.name, out)
		}
	}
	// Missing token, wrong token, and non-holder attempts are rejected.
	if out, err := run(readerA, "run", sessionID, "linux.whoami"); err == nil || !strings.Contains(out, "stale fencing token") {
		t.Fatalf("missing shared fencing token accepted: err=%v out=%s", err, out)
	}
	if out, err := run(readerC, "run", sessionID, "linux.whoami", "--fencing-token", strconv.FormatUint(tokenA, 10),
		"--wait", "--timeout", "10s"); err == nil || !strings.Contains(out, "active lease") {
		t.Fatalf("non-holder shared read not rejected: err=%v out=%s", err, out)
	}
	if out, err := run(readerA, "lease", "acquire", sessionID, "--mode", "exclusive", "--ttl", "2m"); err == nil || !strings.Contains(out, "active lease") {
		t.Fatalf("exclusive acquire while shared readers active unexpectedly allowed: err=%v out=%s", err, out)
	}

	// Independent renew and release: releasing A leaves B active.
	if out := must(readerA, "lease", "renew", sessionID, "--token", strconv.FormatUint(tokenA, 10), "--ttl", "3m"); !strings.Contains(out, "LEASE_MODE_SHARED_READ") || m4ParseToken(t, out) != tokenA {
		t.Fatalf("reader A renew unexpected:\n%s", out)
	}
	afterReleaseA := must(readerA, "lease", "release", sessionID, "--token", strconv.FormatUint(tokenA, 10))
	if !strings.Contains(afterReleaseA, "LEASE_MODE_SHARED_READ") || !strings.Contains(afterReleaseA, "holder=reader-b") {
		t.Fatalf("release A did not leave B active:\n%s", afterReleaseA)
	}
	if out := must(readerB, "run", sessionID, "linux.hostname", "--fencing-token", strconv.FormatUint(tokenB, 10),
		"--wait", "--timeout", "30s"); !strings.Contains(out, "COMMITTED") {
		t.Fatalf("reader B task after A release failed:\n%s", out)
	}
	afterReleaseB := must(readerB, "lease", "release", sessionID, "--token", strconv.FormatUint(tokenB, 10))
	if !strings.Contains(afterReleaseB, "LEASE_MODE_FREE") {
		t.Fatalf("release B did not free lease:\n%s", afterReleaseB)
	}
	// Once FREE, read tasks again run without a lease token.
	if out := must(readerA, "run", sessionID, "linux.whoami", "--wait", "--timeout", "30s"); !strings.Contains(out, "COMMITTED") {
		t.Fatalf("task after lease free failed:\n%s", out)
	}
	eventsOut := must(readerA, "events", "--limit", "500")
	if !strings.Contains(eventsOut, "lease.acquired") || !strings.Contains(eventsOut, "lease.released") {
		t.Fatalf("lease events missing:\n%s", eventsOut)
	}
}
