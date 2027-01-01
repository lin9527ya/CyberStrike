//go:build linux

package e2e

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

// TestM9TCPCarrier verifies the raw length-prefixed TCP carrier end to end:
// enroll with a tcp:// server URL, complete handshake/poll over the optional
// Teamserver TCP listener, rekey over TCP, and execute a capability.
func TestM9TCPCarrier(t *testing.T) {
	if testing.Short() {
		t.Skip("M9 transport e2e skipped in -short")
	}
	tcpAddr := "127.0.0.1:" + itoa(freePort(t))
	e, sessionID := m9StartEnvWith(t, "m9-tcp",
		[]string{"--implant-tcp-addr", tcpAddr, "--transport-rekey-age", "4s"}, nil,
		func(*e2eEnv) []string { return []string{"--server-url", "tcp://" + tcpAddr} })
	cfgBytes, err := os.ReadFile(filepath.Join(e.dir, "implant.json"))
	if err != nil {
		t.Fatalf("read implant config: %v", err)
	}
	if !strings.Contains(string(cfgBytes), "tcp://"+tcpAddr) {
		t.Fatalf("implant config does not embed tcp:// URL: %s", cfgBytes)
	}
	if row := m9ReadSession(t, e, sessionID); row.state != "ONLINE" || row.keyEpoch != 1 {
		t.Fatalf("initial tcp session = %+v", row)
	}
	deadline := time.Now().Add(25 * time.Second)
	for {
		row := m9ReadSession(t, e, sessionID)
		if row.keyEpoch >= 2 && row.state == "ONLINE" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("tcp rekey did not happen; session=%+v", row)
		}
		time.Sleep(300 * time.Millisecond)
	}
	if n := m9CountSessions(t, e); n != 1 {
		t.Fatalf("tcp rekey created extra sessions: %d", n)
	}
	m9RunWhoami(t, e, sessionID)
}

// TestM9DoHCarrier verifies RFC 8484 application/dns-message framing end to
// end via the doh+http:// lab scheme against the Teamserver /dns-query route,
// including a transport rekey and capability execution.
func TestM9DoHCarrier(t *testing.T) {
	if testing.Short() {
		t.Skip("M9 transport e2e skipped in -short")
	}
	e, sessionID := m9StartEnvWith(t, "m9-doh",
		[]string{"--transport-rekey-age", "4s"}, nil,
		func(e *e2eEnv) []string { return []string{"--server-url", "doh+http://" + e.implantAddr} })
	cfgBytes, err := os.ReadFile(filepath.Join(e.dir, "implant.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(cfgBytes), "doh+http://"+e.implantAddr) {
		t.Fatalf("implant config does not embed doh URL: %s", cfgBytes)
	}
	deadline := time.Now().Add(25 * time.Second)
	for {
		row := m9ReadSession(t, e, sessionID)
		if row.keyEpoch >= 2 && row.state == "ONLINE" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("doh rekey did not happen; session=%+v", row)
		}
		time.Sleep(300 * time.Millisecond)
	}
	if n := m9CountSessions(t, e); n != 1 {
		t.Fatalf("doh rekey created extra sessions: %d", n)
	}
	m9RunWhoami(t, e, sessionID)
}

func m9BeaconProfileSpec() string {
	return `{
  "hosts": ["127.0.0.1"],
  "methods": ["POST", "GET"],
  "paths": ["/api/v2/telemetry"],
  "gate": {"token_in": "header", "token_header": "X-Request-Trace", "token_prefix": "tr-", "window_sec": 120, "skew_slices": 1},
  "upstream": {
    "encoding": "base64url_nopad", "content_type": "application/json",
    "payload_field": "meta", "timestamp_field": "ts", "chaff_field": "pad",
    "extra_fields": {"app": "desktop-sync"},
    "passthrough_headers": ["X-CS-Transport"]
  },
  "downstream": {
    "status_code": 200, "content_type": "application/json; charset=utf-8",
    "encoding": "base64url_nopad", "payload_field": "cursor", "chaff_field": "diag",
    "extra_fields": {"ok": true}
  },
  "chaff": {"min_bytes": 8, "max_bytes": 24, "alphabet": "alnum_lower"}
}`
}

// TestM9BeaconShapingDirect verifies direct beacon-level HTTP and WebSocket
// shaping without an edge gateway: c2ctl build --beacon-shaping embeds the
// listener's active profile, the Teamserver gateway accepts shaped requests
// on the profile path, and payloads stay online and run capabilities.
func TestM9BeaconShapingDirect(t *testing.T) {
	if testing.Short() {
		t.Skip("M9 transport e2e skipped in -short")
	}
	e, firstSession := m9StartEnv(t, "m9-beacon", nil)
	dsn := "file:" + filepath.Join(e.dataDir, "teamserver.db") + "?mode=ro"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatal(err)
	}
	var listenerID string
	if err := db.QueryRow(`SELECT listener_id FROM listeners LIMIT 1`).Scan(&listenerID); err != nil {
		db.Close()
		t.Fatalf("read listener id: %v", err)
	}
	db.Close()
	profilePath := filepath.Join(e.dir, "beacon-profile.json")
	if err := os.WriteFile(profilePath, []byte(m9BeaconProfileSpec()), 0o600); err != nil {
		t.Fatal(err)
	}
	e.mustCtl("profile", "publish", "--listener", listenerID, "--id", "beacon-sync", "--version", "1", "--file", profilePath)

	knownSessions := []string{firstSession}
	buildAndRun := func(name, serverURL string) string {
		t.Helper()
		outPath := filepath.Join(e.dir, name)
		killDate := time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339)
		buildOut := e.mustCtl("build", "--implant-lang", "go", "--listener", listenerID, "--out", outPath, "--source", e.root,
			"--server-url", serverURL, "--beacon-shaping", "--sleep", "1", "--jitter", "10", "--kill-date", killDate)
		parseBuildOutput(t, buildOut)
		logPath := filepath.Join(e.dir, name+".log")
		payloadLog, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(outPath)
		cmd.Stdout = payloadLog
		cmd.Stderr = payloadLog
		if err := cmd.Start(); err != nil {
			payloadLog.Close()
			t.Fatal(err)
		}
		t.Cleanup(func() { m3Kill(cmd); payloadLog.Close() })
		sessionID := e.waitForNewSession(knownSessions...)
		knownSessions = append(knownSessions, sessionID)
		m9RunWhoami(t, e, sessionID)
		return sessionID
	}

	httpSession := buildAndRun("payload-beacon-http", "http://"+e.implantAddr)
	wsSession := buildAndRun("payload-beacon-ws", "ws://"+e.implantAddr)
	if httpSession == wsSession {
		t.Fatal("beacon HTTP and WS payloads reused a session unexpectedly")
	}
}

// TestM9OOBHandoffLargeResult verifies blob results above --oob-handoff-bytes
// are uploaded as sealed chunks to /oob/<transfer>/<index> and committed
// through the task engine, burning the OOB offer afterwards.
func TestM9OOBHandoffLargeResult(t *testing.T) {
	if testing.Short() {
		t.Skip("M9 OOB handoff e2e skipped in -short")
	}
	e, sessionID := m9StartEnvWith(t, "m9-oob", []string{"--oob-handoff-bytes", "300000"}, nil, nil)
	data := make([]byte, 600*1024)
	for i := range data {
		data[i] = byte((i*13 + i/31) % 251)
	}
	bigPath := filepath.Join(e.dir, "large.bin")
	if err := os.WriteFile(bigPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	params, _ := json.Marshal(map[string]any{"path": bigPath, "max_bytes": 800000})
	out := e.mustCtl("run", sessionID, "linux.cat", "--params-json", string(params))
	taskID := m4ParseTaskID(t, out)
	detail := m4WaitTaskContains(t, e, taskID, "COMMITTED", 30*time.Second)
	artifactID := m8ParseArtifactID(t, detail)

	logBytes, _ := os.ReadFile(e.whLog)
	if !strings.Contains(string(logBytes), "blob oob handoff offered") {
		t.Fatalf("workhorse log has no OOB handoff offer:\n%s", logBytes)
	}
	dsn := "file:" + filepath.Join(e.dataDir, "teamserver.db") + "?mode=ro"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var state, dbArtifact string
	var chunks, received, total int64
	if err := db.QueryRow(`SELECT state, artifact_id, total_chunks, received_bytes, total_bytes
FROM blob_transfers WHERE task_id = ?`, taskID).Scan(&state, &dbArtifact, &chunks, &received, &total); err != nil {
		t.Fatalf("blob_transfers row: %v", err)
	}
	if state != "COMMITTED" || dbArtifact != artifactID || chunks < 5 || received != total {
		t.Fatalf("oob blob transfer row = state=%s artifact=%s chunks=%d received=%d total=%d", state, dbArtifact, chunks, received, total)
	}
	// Verify artifact bytes round-tripped intact.
	artPath := filepath.Join(e.dir, "large.art")
	e.mustCtl("artifact", "get", artifactID, "--out", artPath)
	raw, err := os.ReadFile(artPath)
	if err != nil {
		t.Fatal(err)
	}
	var fcr pb.FileContentResult
	if err := proto.Unmarshal(raw, &fcr); err != nil {
		t.Fatalf("decode artifact: %v", err)
	}
	if fcr.GetPath() != bigPath || !bytes.Equal(fcr.GetData(), data) {
		t.Fatalf("artifact content mismatch: path=%q size=%d want=%d", fcr.GetPath(), len(fcr.GetData()), len(data))
	}
}
