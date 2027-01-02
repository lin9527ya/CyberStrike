//go:build linux

package e2e

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestM10CheckinDelayConfig(t *testing.T) {
	if testing.Short() {
		t.Skip("M10 checkin delay e2e skipped in -short")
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
	e.workhorse = buildRustWorkhorse(t, root, binDir)
	e.adminAddr = "127.0.0.1:" + strconv.Itoa(freePort(t))
	e.implantAddr = "127.0.0.1:" + strconv.Itoa(freePort(t))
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

	listenerArgs := []string{"listener", "create", "--name", "m10-checkin-delay", "--url", "http://" + e.implantAddr, "--vrf", "vrf-m10-checkin-delay"}
	for _, scope := range testScopes() {
		listenerArgs = append(listenerArgs, "--scope", scope)
	}
	listenerID := strings.Fields(e.mustCtl(listenerArgs...))[1]

	if out, err := e.ctl("implant", "enroll", "--listener", listenerID, "--name", "bad-guard",
		"--out", filepath.Join(dir, "bad-guard.json"), "--env-guard", "paranoid"); err == nil || !strings.Contains(out, "env_guard") {
		t.Fatalf("invalid --env-guard accepted: err=%v out=%s", err, out)
	}
	implantCfg := filepath.Join(dir, "implant.json")
	e.mustCtl("implant", "enroll", "--listener", listenerID, "--name", "checkin-delay-implant",
		"--out", implantCfg, "--sleep", "1", "--jitter", "10", "--checkin-delay-sec", "2", "--drip-delay-ms", "25",
		"--env-guard", "sandbox")
	rawCfg, err := os.ReadFile(implantCfg)
	if err != nil {
		t.Fatal(err)
	}
	var parsedCfg struct {
		CheckinDelaySec uint32 `json:"checkin_delay_sec"`
		DripDelayMs     uint32 `json:"drip_delay_ms"`
		EnvGuard        string `json:"env_guard"`
	}
	if err := json.Unmarshal(rawCfg, &parsedCfg); err != nil {
		t.Fatalf("parse implant config: %v", err)
	}
	if parsedCfg.CheckinDelaySec != 2 || parsedCfg.DripDelayMs != 25 {
		t.Fatalf("stealth config delays = checkin %d drip %d, want 2 / 25", parsedCfg.CheckinDelaySec, parsedCfg.DripDelayMs)
	}
	if parsedCfg.EnvGuard != "sandbox" {
		t.Fatalf("env_guard = %q, want sandbox", parsedCfg.EnvGuard)
	}

	whLog, err := os.OpenFile(e.whLog, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	whCmd = exec.Command(e.workhorse, "-config", implantCfg)
	whCmd.Stdout = whLog
	whCmd.Stderr = whLog
	start := time.Now()
	if err := whCmd.Start(); err != nil {
		t.Fatalf("start workhorse: %v", err)
	}
	time.Sleep(700 * time.Millisecond)
	if out, err := e.ctl("sessions", "ls"); err == nil && strings.Contains(out, "ONLINE") {
		t.Fatalf("session came online before the 2s checkin delay elapsed:\n%s", out)
	}
	sessionID := e.waitForNewSession()
	elapsed := time.Since(start)
	if elapsed < 1700*time.Millisecond {
		t.Fatalf("session %s came online after %s, want >= ~2s checkin delay", sessionID, elapsed)
	}
	out := e.mustCtl("run", sessionID, "linux.whoami", "--wait", "--timeout", "15s")
	if !strings.Contains(out, "COMMITTED") {
		t.Fatalf("whoami after delayed checkin did not commit:\n%s", out)
	}
}
