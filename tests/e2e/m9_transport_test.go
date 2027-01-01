//go:build linux

package e2e

import (
	"database/sql"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// m9StartEnv boots a real Teamserver + Workhorse session with extra
// teamserver args (e.g. rekey/reconcile thresholds) and extra enroll flags
// (e.g. --rekey-after-sec).
func m9StartEnv(t *testing.T, name string, tsExtra []string, enrollExtra ...string) (*e2eEnv, string) {
	t.Helper()
	return m9StartEnvWith(t, name, tsExtra, nil, func(*e2eEnv) []string { return enrollExtra })
}

// m9StartEnvWith is m9StartEnv with optional extra environment variables for
// the Workhorse process and a callback that appends extra flags to the enroll
// command once the teamserver address is known.
func m9StartEnvWith(t *testing.T, name string, tsExtra []string, whEnv []string, enrollExtra func(*e2eEnv) []string) (*e2eEnv, string) {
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
		tsExtraArgs: tsExtra,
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
	enrollArgs := []string{"implant", "enroll", "--listener", listenerID, "--name", name + "-implant",
		"--out", implantCfg, "--sleep", "1", "--jitter", "10"}
	if enrollExtra != nil {
		enrollArgs = append(enrollArgs, enrollExtra(e)...)
	}
	e.mustCtl(enrollArgs...)
	whLog, err := os.OpenFile(e.whLog, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	whCmd = exec.Command(e.workhorse, "-config", implantCfg)
	whCmd.Stdout = whLog
	whCmd.Stderr = whLog
	if len(whEnv) > 0 {
		whCmd.Env = append(os.Environ(), whEnv...)
	}
	if err := whCmd.Start(); err != nil {
		t.Fatalf("start workhorse: %v", err)
	}
	sessionID := e.waitForNewSession()
	return e, sessionID
}

type m9SessionRow struct {
	state     string
	keyEpoch  int
	lastSeen  int64
	hbSleep   int
	hbJitter  int
	hbWindow  string
	hbGen     int
	hbTail    int
	sleepSec  int
	jitterPct int
}

func m9ReadSession(t *testing.T, e *e2eEnv, sessionID string) m9SessionRow {
	t.Helper()
	dsn := "file:" + filepath.Join(e.dataDir, "teamserver.db") + "?mode=ro"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatalf("open teamserver db: %v", err)
	}
	defer db.Close()
	var r m9SessionRow
	if err := db.QueryRow(`
SELECT state, key_epoch, last_seen_at, hb_sleep_sec, hb_jitter_pct, hb_work_window, hb_generation, hb_long_tail_pct, sleep_sec, jitter_pct
FROM sessions WHERE session_id = ?`, sessionID).Scan(&r.state, &r.keyEpoch, &r.lastSeen,
		&r.hbSleep, &r.hbJitter, &r.hbWindow, &r.hbGen, &r.hbTail, &r.sleepSec, &r.jitterPct); err != nil {
		t.Fatalf("read session row: %v", err)
	}
	return r
}

func m9CountSessions(t *testing.T, e *e2eEnv) int {
	t.Helper()
	dsn := "file:" + filepath.Join(e.dataDir, "teamserver.db") + "?mode=ro"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatalf("open teamserver db: %v", err)
	}
	defer db.Close()
	var n int
	if err := db.QueryRow(`SELECT COUNT(1) FROM sessions`).Scan(&n); err != nil {
		t.Fatalf("count sessions: %v", err)
	}
	return n
}

func m9OnlineEvents(t *testing.T, e *e2eEnv, sessionID string) int {
	t.Helper()
	dsn := "file:" + filepath.Join(e.dataDir, "teamserver.db") + "?mode=ro"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatalf("open teamserver db: %v", err)
	}
	defer db.Close()
	var n int
	if err := db.QueryRow(`SELECT COUNT(1) FROM outbox WHERE topic = 'session.online' AND aggregate_id = ?`, sessionID).Scan(&n); err != nil {
		t.Fatalf("count session.online outbox: %v", err)
	}
	return n
}

func m9RunWhoami(t *testing.T, e *e2eEnv, sessionID string) {
	t.Helper()
	out := e.mustCtl("run", sessionID, "linux.whoami")
	taskID := m4ParseTaskID(t, out)
	detail := m4WaitTaskContains(t, e, taskID, "COMMITTED", 20*time.Second)
	if !strings.Contains(detail, "username") {
		t.Fatalf("whoami result missing username:\n%s", detail)
	}
}

// TestM9HeartbeatWorkWindow verifies the HeartbeatPolicy override end to end:
// a work window starting in the near future freezes polling until it opens,
// the session is NOT marked offline/lost during the off-window gap (despite a
// 1s offline grace), and polling resumes once the window opens.
func TestM9HeartbeatWorkWindow(t *testing.T) {
	if testing.Short() {
		t.Skip("M9 transport e2e skipped in -short")
	}
	e, sessionID := m9StartEnv(t, "m9-window",
		[]string{"--reconcile-interval", "500ms", "--session-offline-grace", "1s", "--session-lost-grace", "2s"})

	// Window: same UTC day, starting at a future minute boundary at least 10s
	// away for 2 minutes. Work-window specs have minute granularity, so a
	// start inside the current minute would already be active.
	now := time.Now().UTC()
	start := now.Truncate(time.Minute).Add(time.Minute)
	for start.Sub(now) < 10*time.Second {
		start = start.Add(time.Minute)
	}
	end := start.Add(2 * time.Minute)
	if start.Format("Mon") != end.Format("Mon") {
		t.Skip("too close to UTC midnight for a same-day work window")
	}
	window := fmt.Sprintf("%s %s-%s UTC", start.Format("Mon"), start.Format("15:04"), end.Format("15:04"))

	// An invalid window must be rejected before reaching the server.
	if out, err := e.ctl("sessions", "heartbeat", sessionID, "--sleep", "1",
		"--work-window", "Fri-Mon 09:00-10:00 UTC"); err == nil {
		t.Fatalf("invalid work window accepted:\n%s", out)
	}

	setOut := e.mustCtl("sessions", "heartbeat", sessionID, "--sleep", "1", "--jitter", "0", "--work-window", window, "--long-tail", "100")
	if !strings.Contains(setOut, "generation 1") || !strings.Contains(setOut, window) || !strings.Contains(setOut, "long_tail=100%") {
		t.Fatalf("unexpected heartbeat command output:\n%s", setOut)
	}
	if out := e.mustCtl("sessions", "ls"); !strings.Contains(out, window) {
		t.Fatalf("sessions ls missing work window %q:\n%s", window, out)
	}
	row := m9ReadSession(t, e, sessionID)
	if row.hbGen != 1 || row.hbSleep != 1 || row.hbJitter != 0 || row.hbWindow != window || row.hbTail != 100 {
		t.Fatalf("stored heartbeat override = %+v", row)
	}

	// The implant applies the policy on its next poll (<= ~1.1s).
	deadline := time.Now().Add(6 * time.Second)
	for {
		logBytes, _ := os.ReadFile(e.whLog)
		if strings.Contains(string(logBytes), "heartbeat policy applied") && strings.Contains(string(logBytes), "long_tail_pct=100") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("workhorse never applied the heartbeat policy; log:\n%s", logBytes)
		}
		time.Sleep(100 * time.Millisecond)
	}

	// Off-window: the implant must stop polling. Wait 2.5s for the policy to
	// take effect, snapshot last_seen, then verify it stays frozen for 4s
	// while the session remains ONLINE (a 1s grace would have suspended it).
	time.Sleep(2500 * time.Millisecond)
	before := m9ReadSession(t, e, sessionID)
	if before.state != "ONLINE" {
		t.Fatalf("session not ONLINE before the window: %+v", before)
	}
	time.Sleep(4 * time.Second)
	during := m9ReadSession(t, e, sessionID)
	if during.lastSeen != before.lastSeen {
		t.Fatalf("implant kept polling off-window: last_seen %d -> %d (window %s)", before.lastSeen, during.lastSeen, window)
	}
	if during.state != "ONLINE" {
		t.Fatalf("session suspended off-window despite grace 1s: %+v (window %s)", during, window)
	}

	// Once the window opens the implant resumes polling.
	resumeDeadline := start.Add(8 * time.Second)
	for {
		after := m9ReadSession(t, e, sessionID)
		if after.lastSeen > during.lastSeen && after.state == "ONLINE" {
			break
		}
		if time.Now().After(resumeDeadline) {
			t.Fatalf("implant did not resume after window start %s: %+v", start.Format(time.RFC3339), after)
		}
		time.Sleep(250 * time.Millisecond)
	}

	// Clearing the override reverts the stored policy and the implant logs it.
	clearOut := e.mustCtl("sessions", "heartbeat", sessionID, "--clear")
	if !strings.Contains(clearOut, "window=-") {
		t.Fatalf("unexpected clear output:\n%s", clearOut)
	}
	row = m9ReadSession(t, e, sessionID)
	if row.hbSleep != 0 || row.hbWindow != "" || row.hbGen != 2 || row.hbTail != 0 {
		t.Fatalf("cleared override = %+v", row)
	}
	if out := e.mustCtl("sessions", "ls"); strings.Contains(out, window) {
		t.Fatalf("sessions ls still shows cleared window:\n%s", out)
	}
}

// TestM9SessionRekeyServerTrigger verifies server-initiated rekeying: once a
// transport reaches --transport-rekey-age the server sends KeyEpochNotice,
// the implant rehandshakes at epoch+1, the same session continues ONLINE with
// no duplicate session.online event, and tasks still complete.
func TestM9SessionRekeyServerTrigger(t *testing.T) {
	if testing.Short() {
		t.Skip("M9 transport e2e skipped in -short")
	}
	e, sessionID := m9StartEnv(t, "m9-rekey-server", []string{"--transport-rekey-age", "4s"})

	initial := m9ReadSession(t, e, sessionID)
	if initial.keyEpoch != 1 {
		t.Fatalf("initial key epoch = %d, want 1", initial.keyEpoch)
	}
	deadline := time.Now().Add(25 * time.Second)
	var rekeyed m9SessionRow
	for {
		rekeyed = m9ReadSession(t, e, sessionID)
		if rekeyed.keyEpoch >= 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("server-initiated rekey did not happen; session row %+v", rekeyed)
		}
		time.Sleep(300 * time.Millisecond)
	}
	if rekeyed.state != "ONLINE" {
		t.Fatalf("session not ONLINE after rekey: %+v", rekeyed)
	}
	if n := m9CountSessions(t, e); n != 1 {
		t.Fatalf("rekey created extra sessions: count=%d", n)
	}
	if n := m9OnlineEvents(t, e, sessionID); n != 1 {
		t.Fatalf("session.online events after rekey = %d, want 1", n)
	}
	logBytes, _ := os.ReadFile(e.whLog)
	if !strings.Contains(string(logBytes), "transport rekeyed") {
		t.Fatalf("workhorse log has no rekey entry:\n%s", logBytes)
	}
	m9RunWhoami(t, e, sessionID)
}

// TestM9SessionRekeyImplantTrigger verifies implant-initiated rekeying: with
// --rekey-after-sec 2 the implant rekeys on its own against a teamserver
// using the default (6h) thresholds, keeping the same session.
func TestM9SessionRekeyImplantTrigger(t *testing.T) {
	if testing.Short() {
		t.Skip("M9 transport e2e skipped in -short")
	}
	e, sessionID := m9StartEnv(t, "m9-rekey-implant", nil, "--rekey-after-sec", "2")

	deadline := time.Now().Add(20 * time.Second)
	var row m9SessionRow
	for {
		row = m9ReadSession(t, e, sessionID)
		if row.keyEpoch >= 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("implant-initiated rekey did not happen; session row %+v", row)
		}
		time.Sleep(300 * time.Millisecond)
	}
	if row.state != "ONLINE" {
		t.Fatalf("session not ONLINE after rekey: %+v", row)
	}
	if n := m9CountSessions(t, e); n != 1 {
		t.Fatalf("rekey created extra sessions: count=%d", n)
	}
	if n := m9OnlineEvents(t, e, sessionID); n != 1 {
		t.Fatalf("session.online events after rekey = %d, want 1", n)
	}
	m9RunWhoami(t, e, sessionID)
}
