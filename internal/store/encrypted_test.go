package store

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOpenEncryptedRoundTripAndWrongKey(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "teamserver.db")
	key := bytes.Repeat([]byte{0x5a}, 32)

	db, closeVFS, err := OpenEncrypted(dbPath, key)
	if err != nil {
		t.Fatalf("OpenEncrypted: %v", err)
	}
	if err := Migrate(context.Background(), db); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	secret := "M3-SECRET-OBSERVATION-MARKER"
	if _, err := db.Exec(`INSERT INTO observations (obs_id, vrf_id, entity_type, anchor_type, anchor_value, claim_key, claim_value, taint_level, verification, source_kind, observed_at)
VALUES ('obs1', 'vrf1', 1, 'host', 'h', 'hostname', ?, 1, 1, 1, 1)`, []byte(secret)); err != nil {
		t.Fatalf("insert: %v", err)
	}
	var mode string
	if err := db.QueryRow(`PRAGMA journal_mode`).Scan(&mode); err != nil {
		t.Fatal(err)
	}
	if !strings.EqualFold(mode, "delete") {
		t.Fatalf("encrypted journal_mode=%q, want delete", mode)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if err := closeVFS(); err != nil {
		t.Fatalf("close VFS: %v", err)
	}

	raw, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte(secret)) || bytes.Contains(raw, []byte("SQLite format 3")) {
		t.Fatal("encrypted database on disk contains plaintext schema or data")
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		if _, err := os.Stat(dbPath + suffix); err == nil {
			t.Fatalf("unexpected WAL sidecar %s for XTS database", suffix)
		}
	}

	// Reopen with the correct key.
	db2, closeVFS2, err := OpenEncrypted(dbPath, key)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	var got string
	if err := db2.QueryRow(`SELECT claim_value FROM observations WHERE obs_id='obs1'`).Scan(&got); err != nil {
		t.Fatalf("read after reopen: %v", err)
	}
	if got != secret {
		t.Fatalf("got %q, want %q", got, secret)
	}
	_ = db2.Close()
	_ = closeVFS2()

	// Wrong key: opening may succeed lazily, but any statement must fail.
	badKey := bytes.Repeat([]byte{0x5b}, 32)
	db3, closeVFS3, err := OpenEncrypted(dbPath, badKey)
	if err == nil {
		err = db3.Ping()
		if err == nil {
			_ = db3.Close()
		}
		_ = closeVFS3()
	}
	if err == nil {
		t.Fatal("wrong key opened encrypted database")
	}
}
