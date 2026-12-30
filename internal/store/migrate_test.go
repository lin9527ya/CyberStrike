package store

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestMigrateAppliesAndIsIdempotent(t *testing.T) {
	ctx := context.Background()
	db, err := Open(filepath.Join(t.TempDir(), "teamserver.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = db.Close() }()

	if err := Migrate(ctx, db); err != nil {
		t.Fatalf("first migrate: %v", err)
	}
	if err := Migrate(ctx, db); err != nil {
		t.Fatalf("second migrate: %v", err)
	}

	for _, table := range []string{
		"observations", "entity_anchors", "canonical_nodes", "canonical_edges",
		"world_meta", "sessions", "tasks", "task_transitions", "session_leases",
		"target_rate_locks", "outbox", "audit_ledger", "blobs",
		"capability_manifests", "policy_bundles", "listeners", "implants",
		"payloads", "footprints", "blob_transfers", "projects", "operators",
		"teams", "team_members", "team_invites",
	} {
		var name string
		err := db.QueryRowContext(ctx,
			`SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?`, table,
		).Scan(&name)
		if err != nil {
			t.Fatalf("table %s missing: %v", table, err)
		}
	}

	var mode string
	if err := db.QueryRowContext(ctx, `PRAGMA journal_mode`).Scan(&mode); err != nil {
		t.Fatalf("journal_mode: %v", err)
	}
	if strings.ToLower(mode) != "wal" {
		t.Fatalf("journal_mode = %q, want wal", mode)
	}

	var count int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(1) FROM schema_migrations`).Scan(&count); err != nil {
		t.Fatalf("count migrations: %v", err)
	}
	wantMigrations, err := loadMigrations()
	if err != nil {
		t.Fatalf("load migrations: %v", err)
	}
	if count != len(wantMigrations) {
		t.Fatalf("schema_migrations count = %d, want %d", count, len(wantMigrations))
	}

	var versionSeq int
	if err := db.QueryRowContext(ctx, `SELECT version_seq FROM world_meta WHERE id = 1`).Scan(&versionSeq); err != nil {
		t.Fatalf("world_meta: %v", err)
	}
	if versionSeq != 0 {
		t.Fatalf("world_meta.version_seq = %d, want 0", versionSeq)
	}
}

func TestObservationsAreAppendOnly(t *testing.T) {
	ctx := context.Background()
	db, err := Open(filepath.Join(t.TempDir(), "teamserver.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = db.Close() }()
	if err := Migrate(ctx, db); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	now := time.Now().UTC().UnixMilli()
	if _, err := db.ExecContext(ctx, `
INSERT INTO observations (
  obs_id, vrf_id, entity_type, anchor_type, anchor_value, claim_key, claim_value,
  taint_level, verification, source_kind, observed_at
) VALUES ('obs-1', 'vrf-1', 2, 'ad_sid', 'S-1-5-21-1', 'os_build', X'0102', 0, 1, 1, ?)`, now); err != nil {
		t.Fatalf("insert observation: %v", err)
	}

	_, err = db.ExecContext(ctx, `UPDATE observations SET claim_key = 'tampered' WHERE obs_id = 'obs-1'`)
	if err == nil || !strings.Contains(err.Error(), "append-only") {
		t.Fatalf("update observation error = %v, want append-only abort", err)
	}
	_, err = db.ExecContext(ctx, `DELETE FROM observations WHERE obs_id = 'obs-1'`)
	if err == nil || !strings.Contains(err.Error(), "append-only") {
		t.Fatalf("delete observation error = %v, want append-only abort", err)
	}
}

func TestOpenRejectsEmptyPath(t *testing.T) {
	if _, err := Open("  "); err == nil {
		t.Fatal("Open accepted an empty path")
	}
}
