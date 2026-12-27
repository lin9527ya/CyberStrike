package envelope

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestCreateOpenAndShred(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key_envelope.sealed")
	pass := []byte("correct horse battery staple")
	env, err := Create(path, pass)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	dbKey := append([]byte(nil), env.DBKey()...)
	blobKey := append([]byte(nil), env.BlobKey()...)
	vaultKey := append([]byte(nil), env.VaultKey()...)
	if len(dbKey) != 32 || bytes.Equal(dbKey, blobKey) || bytes.Equal(blobKey, vaultKey) {
		t.Fatal("domain keys must be independent 32-byte keys")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, dbKey) || bytes.Contains(raw, []byte("correct horse")) {
		t.Fatal("key envelope leaks plaintext key or passphrase")
	}
	env.Destroy()
	if env.DBKey() != nil {
		t.Fatal("DBKey after Destroy should be nil")
	}

	opened, err := Open(path, pass)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if !bytes.Equal(opened.DBKey(), dbKey) || !bytes.Equal(opened.BlobKey(), blobKey) ||
		!bytes.Equal(opened.VaultKey(), vaultKey) {
		t.Fatal("reopened keys differ")
	}
	opened.Destroy()

	if _, err := Open(path, []byte("wrong passphrase")); err == nil {
		t.Fatal("Open with wrong passphrase succeeded")
	}
	if _, err := Create(path, pass); err == nil {
		t.Fatal("Create overwrote existing envelope")
	}
	before, _ := os.ReadFile(path)
	if err := Shred(path); err != nil {
		t.Fatalf("Shred: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("envelope still exists after Shred: %v", err)
	}
	if len(before) == 0 {
		t.Fatal("expected non-empty envelope before shred")
	}
}

func TestSealDataRoundTrip(t *testing.T) {
	key := bytes.Repeat([]byte{0x42}, 32)
	secret := []byte("private ca key material")
	sealed, err := SealData(key, secret)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sealed, secret) {
		t.Fatal("sealed data contains plaintext")
	}
	got, err := OpenData(key, sealed)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, secret) {
		t.Fatal("round trip mismatch")
	}
	sealed[len(sealed)-1] ^= 1
	if _, err := OpenData(key, sealed); err == nil {
		t.Fatal("tampered sealed data opened")
	}
	wrong := bytes.Repeat([]byte{0x43}, 32)
	if _, err := OpenData(wrong, sealed); err == nil {
		t.Fatal("wrong key opened sealed data")
	}
}
