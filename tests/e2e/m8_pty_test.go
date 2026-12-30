//go:build linux

package e2e

import (
	"bytes"
	"database/sql"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestM8PtyGlassCabinet verifies the human-only PTY glass-cabinet plugin end
// to end over the L3 pivot mux: default high-noise policy rejects without
// --force, forced open spawns a real Linux PTY shell, stdin/stdout flow over
// PIVOT frames, and the session is persisted as an Asciicast artifact with
// audit/outbox records.
func TestM8PtyGlassCabinet(t *testing.T) {
	if testing.Short() {
		t.Skip("M8 PTY e2e skipped in -short")
	}
	e, sessionID := m9StartEnv(t, "m8-pty", nil)

	// High-noise policy requires explicit human confirmation by default.
	rejected, err := e.ctl("pty", sessionID)
	if err == nil || !strings.Contains(strings.ToLower(rejected), "requires explicit human confirmation") {
		t.Fatalf("non-forced pty should be rejected without opening a shell: err=%v out=%s", err, rejected)
	}

	// Non-interactive stdin executes through the real PTY and exits cleanly.
	cmd := exec.Command(e.c2ctl, "pty", sessionID, "--force")
	cmd.Env = append(os.Environ(), "XDG_CONFIG_HOME="+e.xdg, "TERM=xterm-256color")
	cmd.Stdin = strings.NewReader("echo PTY_GLASS_MARKER_42\nexit\n")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("c2ctl pty --force failed: %v\nstdout:\n%s\nstderr:\n%s", err, stdout.String(), stderr.String())
	}
	if !strings.Contains(stdout.String(), "PTY_GLASS_MARKER_42") {
		t.Fatalf("pty stdout missing marker:\nstdout:\n%s\nstderr:\n%s", stdout.String(), stderr.String())
	}
	if !strings.Contains(stderr.String(), "WARNING:") {
		t.Fatalf("forced pty should report OPSEC warning:\n%s", stderr.String())
	}
	const artifactPrefix = "recording_artifact="
	idx := strings.LastIndex(stderr.String(), artifactPrefix)
	if idx < 0 {
		t.Fatalf("pty close output missing recording artifact:\n%s", stderr.String())
	}
	artifactID := strings.Fields(stderr.String()[idx+len(artifactPrefix):])[0]
	if len(artifactID) != 64 {
		t.Fatalf("recording artifact id = %q, want 64 hex chars", artifactID)
	}

	dsn := "file:" + filepath.Join(e.dataDir, "teamserver.db") + "?mode=ro"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatalf("open teamserver db: %v", err)
	}
	defer db.Close()
	var mime, storagePath, sourceSession, vrf, summary string
	var size int64
	if err := db.QueryRow(`
SELECT mime_type, size_bytes, storage_path, source_session_id, vrf_id, summary
FROM blobs WHERE artifact_id = ?`, artifactID).
		Scan(&mime, &size, &storagePath, &sourceSession, &vrf, &summary); err != nil {
		t.Fatalf("blob row for %s: %v", artifactID, err)
	}
	if mime != "application/x-asciicast" || size == 0 || sourceSession != sessionID || vrf != "vrf-m8-pty" ||
		!strings.Contains(summary, "pty recording") {
		t.Fatalf("unexpected blob row: mime=%q size=%d session=%q vrf=%q summary=%q", mime, size, sourceSession, vrf, summary)
	}
	recording, err := os.ReadFile(storagePath)
	if err != nil {
		t.Fatalf("read recording blob: %v", err)
	}
	if !strings.Contains(string(recording), `"version":2`) || !strings.Contains(string(recording), "PTY_GLASS_MARKER_42") {
		t.Fatalf("unexpected Asciicast recording:\n%s", recording)
	}
	var openAudit, closeAudit, closedOutbox int
	if err := db.QueryRow(`SELECT COUNT(1) FROM audit_ledger WHERE action = 'pty.open' AND target_id = ?`, sessionID).Scan(&openAudit); err != nil || openAudit != 1 {
		t.Fatalf("pty.open audit = %d err=%v", openAudit, err)
	}
	if err := db.QueryRow(`SELECT COUNT(1) FROM audit_ledger WHERE action = 'pty.close' AND target_id = ?`, sessionID).Scan(&closeAudit); err != nil || closeAudit != 1 {
		t.Fatalf("pty.close audit = %d err=%v", closeAudit, err)
	}
	if err := db.QueryRow(`SELECT COUNT(1) FROM outbox WHERE topic = 'pty.closed' AND aggregate_type = 'session' AND aggregate_id = ?`, sessionID).Scan(&closedOutbox); err != nil || closedOutbox != 1 {
		t.Fatalf("pty.closed outbox = %d err=%v", closedOutbox, err)
	}
}
