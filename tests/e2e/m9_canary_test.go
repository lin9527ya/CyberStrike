//go:build linux

package e2e

import (
	"database/sql"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func canaryProfileSpec(methods, path string) string {
	return `{
  "hosts": ["127.0.0.1"],
  "methods": [` + methods + `],
  "paths": ["` + path + `"],
  "gate": {"token_in": "header", "token_header": "X-Request-Trace", "token_prefix": "tr-", "window_sec": 120, "skew_slices": 1},
  "upstream": {
    "encoding": "base64url_nopad", "content_type": "application/json",
    "payload_field": "meta", "timestamp_field": "ts", "chaff_field": "pad",
    "passthrough_headers": ["X-CS-Transport"]
  },
  "downstream": {
    "status_code": 200, "content_type": "application/json; charset=utf-8",
    "encoding": "base64url_nopad", "payload_field": "cursor", "chaff_field": "diag"
  },
  "chaff": {"min_bytes": 8, "max_bytes": 24, "alphabet": "alnum_lower"}
}`
}

type canaryRolloutRow struct {
	step, status, reason, lastError string
	drainedAt                       int64
}

func canaryReadRollout(t *testing.T, e *e2eEnv, rolloutID string) canaryRolloutRow {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+filepath.Join(e.dataDir, "teamserver.db")+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var row canaryRolloutRow
	if err := db.QueryRow(`SELECT step, status, reason, last_error, drained_at FROM shaping_rollouts WHERE rollout_id = ?`, rolloutID).
		Scan(&row.step, &row.status, &row.reason, &row.lastError, &row.drainedAt); err != nil {
		t.Fatalf("read rollout %s: %v", rolloutID, err)
	}
	return row
}

func canaryWaitRollout(t *testing.T, e *e2eEnv, rolloutID, wantStatus string, wantDrained bool, timeout time.Duration) canaryRolloutRow {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		row := canaryReadRollout(t, e, rolloutID)
		if row.status == wantStatus && (!wantDrained || row.drainedAt > 0) {
			return row
		}
		if time.Now().After(deadline) {
			t.Fatalf("rollout %s did not reach status=%s drained=%v: %+v\nworkhorse log:\n%s",
				rolloutID, wantStatus, wantDrained, row, readFileString(e.whLog))
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func readFileString(path string) string {
	b, _ := os.ReadFile(path)
	return string(b)
}

func canaryProfileActive(t *testing.T, e *e2eEnv, profileID string, version int) bool {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+filepath.Join(e.dataDir, "teamserver.db")+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var active int
	if err := db.QueryRow(`SELECT active FROM shaping_profiles WHERE profile_id = ? AND version = ?`, profileID, version).Scan(&active); err != nil {
		t.Fatalf("read profile %s@%d: %v", profileID, version, err)
	}
	return active != 0
}

func canaryStartRollout(t *testing.T, e *e2eEnv, listenerID, version, specPath, sessionID string) string {
	t.Helper()
	out := e.mustCtl("profile", "rollout", "start", "--listener", listenerID, "--id", "beacon-sync",
		"--version", version, "--file", specPath, "--session", sessionID,
		"--max-failures", "2", "--probe-timeout", "20", "--drain-timeout", "1")
	fields := strings.Fields(strings.Split(strings.TrimSpace(out), "\n")[0])
	if len(fields) < 2 || fields[0] != "rollout" {
		t.Fatalf("unexpected rollout start output:\n%s", out)
	}
	return fields[1]
}

// TestM9ShapingCanaryRollout exercises the four-step canary lifecycle against
// a real Workhorse direct-beacon payload:
//
//  1. edge/gateway dual-mount (baseline + candidate profiles active together)
//  2. in-band STAGE directive over the existing control stream
//  3. Workhorse probes the candidate profile on its next poll
//  4. success auto-commits (baseline drains after grace) / an unsupported
//     candidate for a WebSocket session auto-rolls back.
func TestM9ShapingCanaryRollout(t *testing.T) {
	if testing.Short() {
		t.Skip("M9 shaping canary e2e skipped in -short")
	}
	e, baseSession := m9StartEnv(t, "m9-canary", nil)
	db, err := sql.Open("sqlite", "file:"+filepath.Join(e.dataDir, "teamserver.db")+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	var listenerID string
	if err := db.QueryRow(`SELECT listener_id FROM listeners LIMIT 1`).Scan(&listenerID); err != nil {
		db.Close()
		t.Fatal(err)
	}
	db.Close()

	writeSpec := func(name, spec string) string {
		p := filepath.Join(e.dir, name)
		if err := os.WriteFile(p, []byte(spec), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	v1Spec := canaryProfileSpec(`"POST","GET"`, "/api/v2/telemetry")
	v1Path := writeSpec("canary-v1.json", v1Spec)
	e.mustCtl("profile", "publish", "--listener", listenerID, "--id", "beacon-sync", "--version", "1", "--file", v1Path)

	// Exclude the base SDK worker session created by m9StartEnv so each
	// canary payload resolves to the newly started process, independent of
	// the unordered ListSessions result.
	known := []string{baseSession}
	runBeaconPayload := func(name, serverURL string) string {
		t.Helper()
		outPath := filepath.Join(e.dir, name)
		killDate := time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339)
		e.mustCtl("build", "--implant-lang", "go", "--listener", listenerID, "--out", outPath, "--source", e.root,
			"--server-url", serverURL, "--beacon-shaping", "--sleep", "1", "--jitter", "10", "--kill-date", killDate)
		logPath := filepath.Join(e.dir, name+".log")
		logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(outPath)
		cmd.Stdout = logFile
		cmd.Stderr = logFile
		if err := cmd.Start(); err != nil {
			logFile.Close()
			t.Fatal(err)
		}
		t.Cleanup(func() { m3Kill(cmd); logFile.Close() })
		sessionID := e.waitForNewSession(known...)
		known = append(known, sessionID)
		return sessionID
	}

	httpSession := runBeaconPayload("canary-http", "http://"+e.implantAddr)
	m9RunWhoami(t, e, httpSession)

	// 1) Start rollout of v2: dual mount + STAGE; Workhorse probes and the
	// rollout auto-commits, then baseline v1 drains after the 1s grace.
	v2Spec := canaryProfileSpec(`"POST","GET"`, "/api/v3/telemetry")
	v2Path := writeSpec("canary-v2.json", v2Spec)
	rolloutID := canaryStartRollout(t, e, listenerID, "2", v2Path, httpSession)
	if !canaryProfileActive(t, e, "beacon-sync", 1) || !canaryProfileActive(t, e, "beacon-sync", 2) {
		t.Fatal("expected v1 and v2 dual-mounted at rollout start")
	}
	committed := canaryWaitRollout(t, e, rolloutID, "COMMITTED", true, 25*time.Second)
	if committed.reason != "all_canary_probes_passed" {
		t.Fatalf("committed rollout reason = %q", committed.reason)
	}
	if canaryProfileActive(t, e, "beacon-sync", 1) || !canaryProfileActive(t, e, "beacon-sync", 2) {
		t.Fatal("after drain expected v1 inactive and v2 active")
	}
	httpLogPath := filepath.Join(e.dir, "canary-http.log")
	if !m3SessionOnline(e, httpSession) {
		t.Fatalf("http canary session offline after commit:\n%s", readFileString(httpLogPath))
	}
	m9RunWhoami(t, e, httpSession)
	whLog := readFileString(httpLogPath)
	if !strings.Contains(whLog, "shaping canary probe succeeded") || !strings.Contains(whLog, "shaping canary profile committed") {
		t.Fatalf("workhorse log missing probe/commit markers:\n%s", whLog)
	}
	db, err = sql.Open("sqlite", "file:"+filepath.Join(e.dataDir, "teamserver.db")+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{"profile.rollout.start", "profile.rollout.probe_ok", "profile.rollout.committed", "profile.rollout.drained"} {
		var n int
		if err := db.QueryRow(`SELECT COUNT(1) FROM audit_ledger WHERE action = ?`, action).Scan(&n); err != nil || n == 0 {
			db.Close()
			t.Fatalf("audit action %s missing (n=%d err=%v)", action, n, err)
		}
	}
	var commitDirectives int
	if err := db.QueryRow(`SELECT COUNT(1) FROM control_outbox WHERE kind = 'SHAPING_COMMIT' AND task_id = ?`, rolloutID).Scan(&commitDirectives); err != nil || commitDirectives != 1 {
		db.Close()
		t.Fatalf("commit directives=%d err=%v", commitDirectives, err)
	}
	db.Close()

	// 2) A WebSocket beacon session probes a candidate profile that only
	// allows POST. Workhorse rejects it as unsupported and reports
	// E_PROFILE_UNSUPPORTED, which auto-rolls back immediately.
	wsSession := runBeaconPayload("canary-ws", "ws://"+e.implantAddr)
	m9RunWhoami(t, e, wsSession)
	v3Spec := canaryProfileSpec(`"POST"`, "/api/v4/telemetry")
	v3Path := writeSpec("canary-v3.json", v3Spec)
	rollout3 := canaryStartRollout(t, e, listenerID, "3", v3Path, wsSession)
	rolled := canaryWaitRollout(t, e, rollout3, "ROLLED_BACK", false, 20*time.Second)
	if rolled.reason != "probe_rejected" || !strings.Contains(rolled.lastError, "E_PROFILE_UNSUPPORTED") {
		t.Fatalf("rolled back rollout = %+v", rolled)
	}
	if canaryProfileActive(t, e, "beacon-sync", 3) || !canaryProfileActive(t, e, "beacon-sync", 2) {
		t.Fatal("rollback must deactivate candidate v3 and keep baseline v2 active")
	}
	wsLogPath := filepath.Join(e.dir, "canary-ws.log")
	if !m3SessionOnline(e, wsSession) {
		t.Fatalf("ws canary session offline after rollback:\n%s", readFileString(wsLogPath))
	}
	m9RunWhoami(t, e, wsSession)
	if !strings.Contains(readFileString(wsLogPath), "E_PROFILE_UNSUPPORTED") {
		// Workhorse logs directive rejection through the suffixed log; check the
		// rollout audit row instead to keep the assertion robust.
		db, err = sql.Open("sqlite", "file:"+filepath.Join(e.dataDir, "teamserver.db")+"?mode=ro")
		if err != nil {
			t.Fatal(err)
		}
		var detail string
		if err := db.QueryRow(`SELECT detail_json FROM audit_ledger WHERE action = 'profile.rollout.rolled_back' AND target_id = ?`, rollout3).Scan(&detail); err != nil {
			db.Close()
			t.Fatal(err)
		}
		db.Close()
		if !strings.Contains(detail, "E_PROFILE_UNSUPPORTED") {
			t.Fatalf("rollback audit detail missing error code: %s", detail)
		}
	}
}
