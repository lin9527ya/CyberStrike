package server

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLockedAppCanRestartInProcessWithPassphrase(t *testing.T) {
	dir := t.TempDir()
	passPath := filepath.Join(t.TempDir(), "passphrase")
	if err := os.WriteFile(passPath, []byte("inproc-unlock-passphrase\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := Config{
		DataDir: dir, AdminAddr: "127.0.0.1:0", AdminMTLSAddr: "-",
		WebAddr: "127.0.0.1:0", WebMTLSAddr: "-", ImplantAddr: "127.0.0.1:0", EdgeAddr: "127.0.0.1:0",
		OperatorToken: "inproc-token-0123456789", EnvelopePassphraseFile: passPath,
		DeadManTimeout:    150 * time.Millisecond,
		ReconcileInterval: time.Hour,
		Logger:            slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	app, err := Start(context.Background(), cfg)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if !app.EnvelopeEncrypted() {
		t.Fatal("expected envelope-encrypted app")
	}
	if _, err := app.store.DB().Exec(`INSERT INTO listeners (listener_id, name, kind, url, vrf_id, allowed_cidrs_json, status, created_at, updated_at)
VALUES ('listener-inproc','inproc-lab','HTTP','http://127.0.0.1:8080','vrf-i','["127.0.0.0/8"]','ACTIVE',1,1)`); err != nil {
		_ = app.Close()
		t.Fatalf("seed listener: %v", err)
	}
	select {
	case <-app.Done():
	case <-time.After(8 * time.Second):
		_ = app.Close()
		t.Fatal("dead-man switch did not lock the app")
	}
	if !app.Locked() || app.Shredding() {
		t.Fatalf("locked=%v shredding=%v, want locked/reversible", app.Locked(), app.Shredding())
	}
	if _, err := os.Stat(filepath.Join(dir, "key_envelope.sealed")); err != nil {
		t.Fatalf("reversible lock removed key envelope: %v", err)
	}
	// Restart a fresh App in the same process using the injected passphrase.
	cfg2 := cfg
	cfg2.EnvelopePassphraseFile = ""
	cfg2.EnvelopePassphrase = []byte("inproc-unlock-passphrase")
	cfg2.DeadManTimeout = 0
	app2, err := Start(context.Background(), cfg2)
	if err != nil {
		t.Fatalf("restart in-process with provided passphrase: %v", err)
	}
	defer func() { _ = app2.Close() }()
	if !app2.EnvelopeEncrypted() {
		t.Fatal("restarted app is not envelope encrypted")
	}
	// The encrypted database and its seeded listener must be readable again.
	var name string
	if err := app2.store.DB().QueryRow(`SELECT name FROM listeners WHERE listener_id = 'listener-inproc'`).Scan(&name); err != nil || name != "inproc-lab" {
		t.Fatalf("restarted DB listener=%q err=%v", name, err)
	}
}
