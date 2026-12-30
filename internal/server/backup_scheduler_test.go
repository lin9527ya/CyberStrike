package server

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cyberstrike/cyberstrike/internal/backup"
	"github.com/cyberstrike/cyberstrike/internal/envelope"
	"github.com/cyberstrike/cyberstrike/internal/store"
)

func seedSchedulerDataDir(t *testing.T, dir string) {
	t.Helper()
	ctx := context.Background()
	db, err := store.Open(filepath.Join(dir, "teamserver.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO listeners (listener_id, name, kind, url, vrf_id, allowed_cidrs_json, status, created_at, updated_at)
VALUES ('listener-sched','sched-lab','HTTP','http://127.0.0.1:8080','vrf-s','["127.0.0.0/8"]','ACTIVE',1,1)`); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "server_key.json"), []byte(`{"server_id":"srv-sched"}`), 0o600); err != nil {
		t.Fatal(err)
	}
}

func listBackupFiles(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasPrefix(e.Name(), backupFilePrefix) && strings.HasSuffix(e.Name(), backupFileSuffix) {
			names = append(names, e.Name())
		}
	}
	return names
}

func TestScheduledBackupCreationAndRetention(t *testing.T) {
	dataDir := t.TempDir()
	seedSchedulerDataDir(t, dataDir)
	backupDir := t.TempDir()
	// Unrelated files in the backup directory must never be pruned.
	if err := os.WriteFile(filepath.Join(backupDir, "keep-me.txt"), []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	app := &App{
		cfg: Config{
			DataDir: dataDir, BackupDir: backupDir, BackupRetention: 2,
		},
		logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	base := time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC)
	var paths []string
	for i := 0; i < 3; i++ {
		out, err := app.createScheduledBackup(base.Add(time.Duration(i) * time.Second))
		if err != nil {
			t.Fatalf("createScheduledBackup %d: %v", i, err)
		}
		if _, err := backup.Verify(out); err != nil {
			t.Fatalf("verify %s: %v", out, err)
		}
		paths = append(paths, out)
		time.Sleep(2 * time.Millisecond)
	}
	names := listBackupFiles(t, backupDir)
	if len(names) != 2 {
		t.Fatalf("retained backups = %v, want 2", names)
	}
	if _, err := os.Stat(paths[0]); !os.IsNotExist(err) {
		t.Fatalf("oldest backup not pruned: %v", err)
	}
	for _, p := range paths[1:] {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("newer backup missing %s: %v", p, err)
		}
	}
	if _, err := os.Stat(filepath.Join(backupDir, "keep-me.txt")); err != nil {
		t.Fatalf("unrelated file pruned: %v", err)
	}
}

func TestScheduledBackupLoopStopsOnCancel(t *testing.T) {
	dataDir := t.TempDir()
	seedSchedulerDataDir(t, dataDir)
	backupDir := t.TempDir()
	app := &App{
		cfg:    Config{DataDir: dataDir, BackupDir: backupDir, BackupRetention: 5},
		logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go runBackupScheduler(ctx, app, 25*time.Millisecond, done)
	deadline := time.Now().Add(4 * time.Second)
	for len(listBackupFiles(t, backupDir)) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if names := listBackupFiles(t, backupDir); len(names) == 0 {
		t.Fatal("scheduler did not create a backup")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("scheduler did not stop on cancel")
	}
	// A disabled configuration closes done immediately.
	done2 := make(chan struct{})
	runBackupScheduler(context.Background(), &App{cfg: Config{DataDir: dataDir}}, time.Hour, done2)
	select {
	case <-done2:
	default:
		t.Fatal("disabled scheduler did not close done")
	}
}

func TestScheduledBackupEncryptedLiveDataDir(t *testing.T) {
	dir := t.TempDir()
	pass := []byte("sched-backup-passphrase")
	env, err := envelope.Create(filepath.Join(dir, "key_envelope.sealed"), pass)
	if err != nil {
		t.Fatal(err)
	}
	defer env.Destroy()
	dbPath := filepath.Join(dir, "teamserver.db")
	db, closer, err := store.OpenEncrypted(dbPath, env.DBKey())
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = db.Close()
		_ = closer()
	}()
	if err := store.Migrate(context.Background(), db); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO listeners (listener_id, name, kind, url, vrf_id, allowed_cidrs_json, status, created_at, updated_at)
VALUES ('listener-encsched','enc-sched','HTTP','http://127.0.0.1:8080','vrf-es','["127.0.0.0/8"]','ACTIVE',1,1)`); err != nil {
		t.Fatal(err)
	}
	backupDir := t.TempDir()
	app := &App{
		cfg:               Config{DataDir: dir, BackupDir: backupDir, BackupRetention: 2},
		envelope:          env,
		envelopeEncrypted: true,
		logger:            slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	out, err := app.createScheduledBackup(time.Now().UTC())
	if err != nil {
		t.Fatalf("encrypted live scheduled backup: %v", err)
	}
	res, err := backup.Verify(out)
	if err != nil || !res.Manifest.Encrypted || !res.Manifest.Online {
		t.Fatalf("encrypted backup manifest = %+v err=%v", res, err)
	}
}
