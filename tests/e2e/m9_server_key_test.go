//go:build linux

package e2e

import (
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/cyberstrike/cyberstrike/internal/pki"
)

func m9QueryString(t *testing.T, e *e2eEnv, query string, args ...any) string {
	t.Helper()
	dsn := "file:" + filepath.Join(e.dataDir, "teamserver.db") + "?mode=ro"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatalf("open teamserver db: %v", err)
	}
	defer db.Close()
	var out string
	if err := db.QueryRow(query, args...).Scan(&out); err != nil {
		t.Fatalf("query %q: %v", query, err)
	}
	return out
}

func m9ReadSessionKeyEpochs(t *testing.T, e *e2eEnv, sessionID string) (int, int) {
	t.Helper()
	dsn := "file:" + filepath.Join(e.dataDir, "teamserver.db") + "?mode=ro"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatalf("open teamserver db: %v", err)
	}
	defer db.Close()
	var keyEpoch, serverKeyEpoch int
	if err := db.QueryRow(`SELECT key_epoch, server_key_epoch FROM sessions WHERE session_id = ?`, sessionID).
		Scan(&keyEpoch, &serverKeyEpoch); err != nil {
		t.Fatalf("read session epochs: %v", err)
	}
	return keyEpoch, serverKeyEpoch
}

// TestM9ServerKeyRotation covers M9 server static key dual-slot rotation end
// to end: cold-root signed activation, P0 ServerKeyUpdate delivery to an
// existing session, rekey under the new static key without a new session, new
// payloads embedding the new epoch/public key/cold-root verify key, and
// previous-epoch retirement after grace.
func TestM9ServerKeyRotation(t *testing.T) {
	if testing.Short() {
		t.Skip("M9 server key e2e skipped in -short")
	}
	keyDir := t.TempDir()
	root, err := pki.GenerateColdRoot()
	if err != nil {
		t.Fatal(err)
	}
	privPath := filepath.Join(keyDir, "cold_root.pem")
	if err := root.Save(privPath); err != nil {
		t.Fatal(err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(root.Public)
	if err != nil {
		t.Fatal(err)
	}
	pubPath := filepath.Join(keyDir, "cold_root_pub.pem")
	if err := os.WriteFile(pubPath, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}), 0o600); err != nil {
		t.Fatal(err)
	}

	e, sessionID := m9StartEnv(t, "m9-server-key", []string{
		"--cold-root-pubkey", pubPath, "--server-key-retire-grace", "1s",
	})
	statusOut := e.mustCtl("server-key", "status")
	if !strings.Contains(statusOut, "cold_root_configured=true") ||
		!regexp.MustCompile(`(?m)^1\s+current\s+`).MatchString(statusOut) {
		t.Fatalf("unexpected initial server-key status:\n%s", statusOut)
	}
	keyEpoch, serverKeyEpoch := m9ReadSessionKeyEpochs(t, e, sessionID)
	if keyEpoch != 1 || serverKeyEpoch != 1 {
		t.Fatalf("initial epochs key=%d server_key=%d, want 1/1", keyEpoch, serverKeyEpoch)
	}

	// Prepare the pending epoch 2 key, sign offline with the cold root CLI,
	// then activate it.
	prepOut := e.mustCtl("server-key", "prepare")
	epochRe := regexp.MustCompile(`pending server key epoch (\d+)`)
	pubRe := regexp.MustCompile(`public key: ([A-Za-z0-9+/=]+)`)
	em := epochRe.FindStringSubmatch(prepOut)
	pm := pubRe.FindStringSubmatch(prepOut)
	if len(em) != 2 || em[1] != "2" || len(pm) != 2 {
		t.Fatalf("unexpected prepare output:\n%s", prepOut)
	}
	pendingPub := pm[1]
	pubBytes, err := base64.StdEncoding.DecodeString(pendingPub)
	if err != nil || len(pubBytes) != 32 {
		t.Fatalf("pending public key %q invalid: %v", pendingPub, err)
	}
	sigPath := filepath.Join(keyDir, "epoch2.sig")
	e.mustCtl("server-key", "sign", "--key", privPath, "--epoch", "2", "--public-key", pendingPub, "--out", sigPath)
	actOut := e.mustCtl("server-key", "activate", "--epoch", "2", "--public-key", pendingPub, "--signature-file", sigPath)
	if !strings.Contains(actOut, "current epoch 2") || !strings.Contains(actOut, "previous epoch 1") {
		t.Fatalf("unexpected activate output:\n%s", actOut)
	}

	// The existing session receives ServerKeyUpdate, adopts the new server
	// key and rekeys the same session (no new session, no duplicate online).
	deadline := time.Now().Add(20 * time.Second)
	for {
		keyEpoch, serverKeyEpoch = m9ReadSessionKeyEpochs(t, e, sessionID)
		if keyEpoch >= 2 && serverKeyEpoch == 2 {
			break
		}
		if time.Now().After(deadline) {
			logBytes, _ := os.ReadFile(e.whLog)
			t.Fatalf("session did not adopt rotated server key (key=%d server_key=%d); workhorse log:\n%s",
				keyEpoch, serverKeyEpoch, logBytes)
		}
		time.Sleep(250 * time.Millisecond)
	}
	if n := m9CountSessions(t, e); n != 1 {
		t.Fatalf("server key rotation created extra sessions: count=%d", n)
	}
	if n := m9OnlineEvents(t, e, sessionID); n != 1 {
		t.Fatalf("session.online events after server key rotation = %d, want 1", n)
	}
	whLog, _ := os.ReadFile(e.whLog)
	if !strings.Contains(string(whLog), "server key update adopted") {
		t.Fatalf("workhorse log missing server key adoption:\n%s", whLog)
	}
	statusOut = e.mustCtl("server-key", "status")
	if !regexp.MustCompile(`(?m)^2\s+current\s+`).MatchString(statusOut) ||
		!regexp.MustCompile(`(?m)^1\s+previous\s+`).MatchString(statusOut) ||
		!strings.Contains(statusOut, "sessions current=1 previous=0") {
		t.Fatalf("unexpected status after adoption:\n%s", statusOut)
	}
	m9RunWhoami(t, e, sessionID)

	// Payloads enrolled after activation embed the new static key epoch, its
	// public key and the cold-root verify key.
	listenerID := m9QueryString(t, e, `SELECT listener_id FROM sessions WHERE session_id = ?`, sessionID)
	newCfgPath := filepath.Join(keyDir, "new-implant.json")
	e.mustCtl("implant", "enroll", "--listener", listenerID, "--name", "m9-key-new",
		"--out", newCfgPath, "--sleep", "1", "--jitter", "10")
	cfgRaw, err := os.ReadFile(newCfgPath)
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(cfgRaw, &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg["server_key_epoch"] != float64(2) || cfg["server_public_key"] != pendingPub ||
		cfg["cold_root_public_key"] != base64.StdEncoding.EncodeToString(root.Public) {
		t.Fatalf("new payload config missing rotation fields: %v", cfg)
	}

	// After the grace period and once the session has moved to epoch 2 the
	// previous key can be retired.
	time.Sleep(1200 * time.Millisecond)
	retireOut := e.mustCtl("server-key", "retire", "--epoch", "1")
	if !strings.Contains(retireOut, "retired server key epoch 1") || !strings.Contains(retireOut, "current epoch 2") {
		t.Fatalf("unexpected retire output:\n%s", retireOut)
	}
	statusOut = e.mustCtl("server-key", "status")
	if regexp.MustCompile(`(?m)^\d+\s+previous\s+`).MatchString(statusOut) ||
		!regexp.MustCompile(`(?m)^2\s+current\s+`).MatchString(statusOut) {
		t.Fatalf("unexpected status after retire:\n%s", statusOut)
	}
	m9RunWhoami(t, e, sessionID)
}
