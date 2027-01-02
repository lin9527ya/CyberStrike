package e2e

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// TestRustWorkhorseDefaultBuildSmoke verifies Phase 4 defaults end to end:
// `c2ctl build` without --implant-lang produces the Rust Workhorse, --ghost
// builds the reduced Ghost profile (no Pivot/P2P surface), and both connect
// to a real Teamserver and commit a task. It is opt-in because it requires a
// working Rust toolchain (and a host linker for the Rust GNU target).
func TestRustWorkhorseDefaultBuildSmoke(t *testing.T) {
	if os.Getenv("CYBERSTRIKE_RUST_E2E") != "1" {
		t.Skip("set CYBERSTRIKE_RUST_E2E=1 to run the Rust Workhorse end-to-end smoke test")
	}
	if runtime.GOOS != "windows" && runtime.GOOS != "linux" {
		t.Skip("Rust Workhorse e2e smoke runs on windows/linux amd64 hosts only")
	}
	if runtime.GOARCH != "amd64" {
		t.Skip("Rust Workhorse e2e smoke runs on amd64 hosts only")
	}
	if _, err := exec.LookPath("cargo"); err != nil {
		t.Fatalf("CYBERSTRIKE_RUST_E2E=1 requires cargo in PATH: %v", err)
	}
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
	exeExt := ""
	if runtime.GOOS == "windows" {
		exeExt = ".exe"
	}
	e.teamserver = buildBinary(t, root, binDir, "./cmd/teamserver", "teamserver"+exeExt)
	e.c2ctl = buildBinary(t, root, binDir, "./cmd/c2ctl", "c2ctl"+exeExt)
	e.adminAddr = fmt.Sprintf("127.0.0.1:%d", freePort(t))
	e.implantAddr = fmt.Sprintf("127.0.0.1:%d", freePort(t))
	t.Cleanup(func() {
		e.stopTeamserver()
		if t.Failed() {
			tsLog, _ := os.ReadFile(e.tsLog)
			t.Logf("teamserver log:\n%s", tsLog)
		}
	})
	e.startTeamserver()
	e.login()
	scopeArgs := []string{"listener", "create", "--name", "rust-lab",
		"--url", "http://" + e.implantAddr, "--vrf", "vrf-lab"}
	for _, scope := range testScopes() {
		scopeArgs = append(scopeArgs, "--scope", scope)
	}
	listenerOut := e.mustCtl(scopeArgs...)
	fields := strings.Fields(listenerOut)
	if len(fields) < 2 || fields[0] != "listener" {
		t.Fatalf("unexpected listener output: %q", listenerOut)
	}
	listenerID := fields[1]

	var online []string
	buildAndRun := func(name string, extra ...string) (sessionID, payloadID string) {
		t.Helper()
		outPath := filepath.Join(e.dir, name+exeExt)
		args := []string{
			"build", "--listener", listenerID, "--name", name, "--out", outPath,
			"--source", root, "--sleep", "1", "--jitter", "0",
			"--kill-date", time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339),
		}
		args = append(args, extra...)
		buildOut := e.mustCtl(args...)
		payloadID, _ = parseBuildOutput(t, buildOut)
		payloadBytes, err := os.ReadFile(outPath)
		if err != nil {
			t.Fatalf("read built payload: %v", err)
		}
		for _, needle := range []string{".cargo/registry", ".cargo\\registry", "index.crates.io"} {
			if bytes.Contains(payloadBytes, []byte(needle)) {
				t.Fatalf("built payload embeds Cargo registry path marker %q", needle)
			}
		}
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			if bytes.Contains(payloadBytes, []byte(filepath.Join(home, ".cargo")+string(os.PathSeparator))) {
				t.Fatalf("built payload embeds host Cargo home path %q", home)
			}
		}
		specOut := e.mustCtl("payloads", "show", payloadID)
		if !strings.Contains(specOut, `"implant_lang":"rust"`) {
			t.Fatalf("default build did not record implant_lang=rust:\n%s", specOut)
		}
		if len(extra) > 0 && extra[0] == "--ghost" && !strings.Contains(specOut, `"ghost":true`) {
			t.Fatalf("ghost build did not record ghost=true:\n%s", specOut)
		}
		if strings.Contains(strings.Join(extra, " "), "--ghost-native") && !strings.Contains(specOut, `"ghost_native":true`) {
			t.Fatalf("ghost-native build did not record ghost_native=true:\n%s", specOut)
		}
		logFile, err := os.OpenFile(filepath.Join(e.dir, name+".log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(outPath)
		cmd.Stdout = logFile
		cmd.Stderr = logFile
		if err := cmd.Start(); err != nil {
			t.Fatalf("start %s: %v", name, err)
		}
		t.Cleanup(func() {
			if cmd.Process != nil {
				_ = cmd.Process.Kill()
				_, _ = cmd.Process.Wait()
			}
			_ = logFile.Close()
		})
		sessionID = e.waitForNewSession(online...)
		online = append(online, sessionID)
		return sessionID, payloadID
	}

	defaultSession, _ := buildAndRun("rust-default")
	whoOut := e.mustCtl("run", defaultSession, "linux.whoami", "--wait", "--timeout", "30s")
	if !strings.Contains(whoOut, "TASK_STATE_COMMITTED") || !strings.Contains(whoOut, `"username"`) {
		t.Fatalf("default Rust Workhorse task failed:\n%s", whoOut)
	}

	ghostSession, _ := buildAndRun("rust-ghost", "--ghost")
	ghostWho := e.mustCtl("run", ghostSession, "linux.whoami", "--wait", "--timeout", "30s")
	if !strings.Contains(ghostWho, "TASK_STATE_COMMITTED") || !strings.Contains(ghostWho, `"username"`) {
		t.Fatalf("Ghost Rust Workhorse task failed:\n%s", ghostWho)
	}
	p2pOut := e.mustCtl("run", ghostSession, "linux.p2p_listen",
		"--param", "listen=127.0.0.1:0", "--param", "transport=relay",
		"--wait", "--timeout", "30s")
	if !strings.Contains(p2pOut, "TASK_STATE_FAILED") || !strings.Contains(p2pOut, "not available in the Ghost build profile") {
		t.Fatalf("Ghost profile p2p_listen should be unavailable:\n%s", p2pOut)
	}
	if runtime.GOOS == "windows" {
		if _, err := exec.LookPath("x86_64-w64-mingw32-gcc"); err != nil {
			t.Logf("skipping ghost-native reflective smoke: mingw-w64 gcc not on PATH: %v", err)
			return
		}
		nativeSession, _ := buildAndRun("rust-ghost-native", "--ghost", "--ghost-native")
		nativeWho := e.mustCtl("run", nativeSession, "linux.whoami", "--wait", "--timeout", "30s")
		if !strings.Contains(nativeWho, "TASK_STATE_COMMITTED") || !strings.Contains(nativeWho, `"username"`) {
			t.Fatalf("Ghost native reflective Rust Workhorse task failed:\n%s", nativeWho)
		}
	}
	if runtime.GOOS == "linux" {
		if _, err := exec.LookPath("go"); err != nil {
			t.Fatalf("ghost-native Linux same-process loader requires go in PATH: %v", err)
		}
		nativeSession, _ := buildAndRun("rust-ghost-native", "--ghost", "--ghost-native",
			"--text-self-encrypt", "--sleep", "6")
		nativeWho := e.mustCtl("run", nativeSession, "linux.whoami", "--wait", "--timeout", "30s")
		if !strings.Contains(nativeWho, "TASK_STATE_COMMITTED") || !strings.Contains(nativeWho, `"username"`) {
			t.Fatalf("Ghost native Linux same-process Rust Workhorse task failed:\n%s", nativeWho)
		}
		nativeLog, _ := os.ReadFile(filepath.Join(e.dir, "rust-ghost-native.log"))
		if !strings.Contains(string(nativeLog), "text self-encrypt sleep_ms=") ||
			!strings.Contains(string(nativeLog), "text self-encrypt restored") {
			t.Fatalf("Linux Ghost native payload did not exercise deep-sleep text self-encryption:\n%s", nativeLog)
		}
	}
}
