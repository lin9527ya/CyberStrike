package blob

import (
	"bytes"
	"os"
	"testing"
)

func TestPutGetAndValidation(t *testing.T) {
	root := t.TempDir()
	s, err := New(root)
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	data := []byte("structured evidence")
	id1, n, err := s.Put(data)
	if err != nil {
		t.Fatalf("put: %v", err)
	}
	if n != int64(len(data)) || len(id1) != 64 {
		t.Fatalf("put returned id=%q n=%d", id1, n)
	}
	id2, _, err := s.Put(data)
	if err != nil || id2 != id1 {
		t.Fatalf("content-addressing failed: %q vs %q, %v", id1, id2, err)
	}
	got, err := s.Get(id1)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("get = %q, %v", got, err)
	}
	if _, err := s.Get("../escape"); err == nil {
		t.Fatal("invalid id accepted")
	}
	if _, err := New(""); err == nil {
		t.Fatal("empty root accepted")
	}
}

func TestEncryptedPutGetAndKeySeparation(t *testing.T) {
	root := t.TempDir()
	key := bytes.Repeat([]byte{0x11}, 32)
	s, err := NewWithKey(root, key)
	if err != nil {
		t.Fatalf("new encrypted: %v", err)
	}
	data := []byte("encrypted structured evidence with marker SECRET-BLOB")
	id, n, err := s.Put(data)
	if err != nil || n != int64(len(data)) {
		t.Fatalf("put: id=%s n=%d err=%v", id, n, err)
	}
	onDisk, err := os.ReadFile(mustPath(t, s, id))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(onDisk, []byte("SECRET-BLOB")) || bytes.Contains(onDisk, data) {
		t.Fatal("encrypted blob leaks plaintext")
	}
	got, err := s.Get(id)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("get: %q err=%v", got, err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get(id); err == nil {
		t.Fatal("closed store served get")
	}

	// Reopen with the correct key.
	reopened, err := NewWithKey(root, key)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := reopened.Get(id); err != nil || !bytes.Equal(got, data) {
		t.Fatalf("reopen get: %q err=%v", got, err)
	}

	// Wrong key must fail authentication.
	wrong, err := NewWithKey(root, bytes.Repeat([]byte{0x22}, 32))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wrong.Get(id); err == nil {
		t.Fatal("wrong key decrypted blob")
	}

	// Plain store must refuse encrypted blobs.
	plain, err := New(root)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := plain.Get(id); err == nil {
		t.Fatal("plain store read encrypted blob")
	}
}

func mustPath(t *testing.T, s *Store, id string) string {
	t.Helper()
	p, err := s.Path(id)
	if err != nil {
		t.Fatal(err)
	}
	return p
}
