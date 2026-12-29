//go:build linux

package e2e

import (
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestM8HighNoiseCapabilityPack exercises the M8-4 high-noise capabilities
// end-to-end through the default governance pipeline: every capability lands
// in PENDING_APPROVAL, runs after explicit human approval, and
// persist_install/persist_remove close the footprint loop.
func TestM8HighNoiseCapabilityPack(t *testing.T) {
	if testing.Short() {
		t.Skip("M8 high-noise e2e skipped in -short")
	}
	e, sessionID := m8StartEnv(t, "m8-highnoise")

	runApproved := func(capabilityID, paramsJSON string) (string, string) {
		t.Helper()
		args := []string{"run", sessionID, capabilityID}
		if paramsJSON != "" {
			args = append(args, "--params-json", paramsJSON)
		}
		out := e.mustCtl(args...)
		if !strings.Contains(out, "PENDING_APPROVAL") {
			t.Fatalf("%s should require HITL approval:\n%s", capabilityID, out)
		}
		taskID := m4ParseTaskID(t, out)
		approveOut := e.mustCtl("approvals", "approve", taskID, "--reason", "m8 high-noise reviewed")
		if !strings.Contains(approveOut, "QUEUED") {
			t.Fatalf("%s approval did not queue task:\n%s", capabilityID, approveOut)
		}
		detail := m4WaitTaskContains(t, e, taskID, "COMMITTED", 20*time.Second)
		return taskID, detail
	}

	// 1) token_enum: read-only identity/privilege enumeration.
	_, tokenDetail := runApproved("linux.token_enum", `{}`)
	for _, want := range []string{`"supported": true`, `"os": "linux"`, `capabilities`} {
		if !strings.Contains(tokenDetail, want) {
			t.Fatalf("token_enum result missing %q:\n%s", want, tokenDetail)
		}
	}

	// 2) cred_collect: bounded secret collection with digest and hint.
	credContent := []byte("aws_secret_access_key=m8-e2e-secret\n")
	credPath := filepath.Join(e.dir, "aws_credentials")
	if err := os.WriteFile(credPath, credContent, 0o600); err != nil {
		t.Fatal(err)
	}
	credParams, _ := json.Marshal(map[string]any{"path": credPath, "max_bytes": 4096})
	_, credDetail := runApproved("linux.cred_collect", string(credParams))
	credSum := m8SHA256Hex(credContent)
	if !strings.Contains(credDetail, credSum) || !strings.Contains(credDetail, `"kind": "cloud_token"`) {
		t.Fatalf("cred_collect result missing digest/kind:\n%s", credDetail)
	}

	// 3) persist_install: writes the entry, registers a pending footprint, and
	// persist_remove verifies a matching cleanup task.
	persistPath := filepath.Join(e.dir, "m8-persist-entry")
	installParams, _ := json.Marshal(map[string]any{
		"mechanism": "file", "name": "e2e-persist", "path": persistPath, "command": "echo m8-persist",
	})
	_, installDetail := runApproved("linux.persist_install", string(installParams))
	if !strings.Contains(installDetail, `"installed": true`) {
		t.Fatalf("persist_install result = %s", installDetail)
	}
	persisted, err := os.ReadFile(persistPath)
	if err != nil || string(persisted) != "echo m8-persist\n" {
		t.Fatalf("persisted file = %q err=%v", persisted, err)
	}
	mustContain := func(out string, wants ...string) {
		t.Helper()
		for _, want := range wants {
			if !strings.Contains(out, want) {
				t.Fatalf("missing %q in:\n%s", want, out)
			}
		}
	}
	mustContain(e.mustCtl("cleanup", "plan", "--session", sessionID), "linux.persist_remove", persistPath)

	removeParams, _ := json.Marshal(map[string]any{"name": "e2e-persist", "path": persistPath})
	_, removeDetail := runApproved("linux.persist_remove", string(removeParams))
	mustContain(removeDetail, `"removed": true`, `"existed": true`)
	if _, err := os.Stat(persistPath); !os.IsNotExist(err) {
		t.Fatalf("persist path still exists after cleanup: %v", err)
	}
	if planAfter := e.mustCtl("cleanup", "plan", "--session", sessionID); strings.Contains(planAfter, persistPath) {
		t.Fatalf("cleanup plan still lists removed footprint:\n%s", planAfter)
	}

	// 4) inject: approval gate applies; Linux reports the capability gate
	// outcome without executing anything.
	_, injectDetail := runApproved("linux.inject", `{"pid":1,"shellcode_base64":"ww=="}`)
	mustContain(injectDetail, `"supported": false`, `"os": "linux"`)

	// SQLite assertions: observations, secret projection, footprint and audit
	// ledger/outbox trail.
	dsn := "file:" + filepath.Join(e.dataDir, "teamserver.db") + "?mode=ro"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	count := func(query string, args ...any) int {
		t.Helper()
		var n int
		if err := db.QueryRow(query, args...).Scan(&n); err != nil {
			t.Fatalf("query %q: %v", query, err)
		}
		return n
	}
	if n := count(`SELECT COUNT(1) FROM observations WHERE claim_key = 'task.result.linux.cred_collect'`); n != 1 {
		t.Fatalf("cred_collect observation count = %d, want 1", n)
	}
	if n := count(`SELECT COUNT(1) FROM entity_anchors WHERE anchor_type = 'secret_ref' AND anchor_value = ?`, "cred:"+credPath); n != 1 {
		t.Fatalf("cred_collect secret_ref anchor count = %d, want 1", n)
	}
	if n := count(`SELECT COUNT(1) FROM footprints WHERE cleanup_capability_id = 'linux.persist_remove' AND status = 'VERIFIED_CLEANED' AND cleanup_params_json LIKE '%e2e-persist%'`); n != 1 {
		t.Fatalf("verified persistence footprint count = %d, want 1", n)
	}
	if n := count(`SELECT COUNT(1) FROM outbox WHERE topic = 'footprint.created'`); n < 1 {
		t.Fatalf("footprint.created outbox count = %d", n)
	}
	if n := count(`SELECT COUNT(1) FROM outbox WHERE topic = 'footprint.cleaned'`); n < 1 {
		t.Fatalf("footprint.cleaned outbox count = %d", n)
	}
	if n := count(`SELECT COUNT(1) FROM audit_ledger WHERE action = 'approval.approve'`); n < 5 {
		t.Fatalf("approval.approve audit count = %d, want >= 5", n)
	}
}
