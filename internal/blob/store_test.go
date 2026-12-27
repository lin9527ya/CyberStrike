package blob

import (
	"bytes"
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
