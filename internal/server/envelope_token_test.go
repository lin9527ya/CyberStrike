package server

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestEnvelopeOperatorTokenPersistenceAndStartShredCleansArtifacts(t *testing.T) {
	dir := t.TempDir()
	passPath := filepath.Join(dir, "passphrase")
	if err := os.WriteFile(passPath, []byte("test-envelope-passphrase\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dataDir := filepath.Join(dir, "data")
	const token = "bootstrap-operator-token-1234567890"
	cfg := Config{
		DataDir:                dataDir,
		AdminAddr:              "127.0.0.1:0",
		AdminMTLSAddr:          "-",
		WebAddr:                "-",
		WebMTLSAddr:            "-",
		ImplantAddr:            "127.0.0.1:0",
		EdgeAddr:               "127.0.0.1:0",
		OperatorToken:          token,
		EnvelopePassphraseFile: passPath,
	}
	app, err := Start(context.Background(), cfg)
	if err != nil {
		t.Fatalf("first start: %v", err)
	}
	sealedTokenPath := filepath.Join(dataDir, "operator.token.sealed")
	sealedRaw, err := os.ReadFile(sealedTokenPath)
	if err != nil {
		_ = app.Close()
		t.Fatalf("operator.token.sealed not persisted: %v", err)
	}
	if bytes.Contains(sealedRaw, []byte(token)) {
		_ = app.Close()
		t.Fatal("operator.token.sealed contains plaintext token")
	}
	if err := app.Close(); err != nil {
		_ = err
	}

	// Restart without --operator-token: the sealed token must be restored.
	cfgRestart := cfg
	cfgRestart.OperatorToken = ""
	app2, err := Start(context.Background(), cfgRestart)
	if err != nil {
		t.Fatalf("restart without --operator-token: %v", err)
	}
	if app2.OperatorToken() != token {
		_ = app2.Close()
		t.Fatalf("restored operator token = %q, want original", app2.OperatorToken())
	}
	// Create an orphaned staging file and verify StartShred wipes it along with
	// sealed credentials and the envelope.
	stagingFile := filepath.Join(dataDir, "blobs-staging", "orphan-transfer.part")
	if err := os.MkdirAll(filepath.Dir(stagingFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(stagingFile, []byte("staging-secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := app2.StartShred(); err != nil {
		_ = app2.Close()
		t.Fatalf("StartShred: %v", err)
	}
	select {
	case <-app2.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("StartShred did not close app")
	}
	for _, p := range []string{
		filepath.Join(dataDir, "key_envelope.sealed"),
		sealedTokenPath,
		filepath.Join(dataDir, "server_key.sealed"),
		filepath.Join(dataDir, "pki", "ca_control.key"),
		filepath.Join(dataDir, "pki", "ca_edge.key"),
		stagingFile,
	} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("file still present after shred: %s (err=%v)", p, err)
		}
	}
}
