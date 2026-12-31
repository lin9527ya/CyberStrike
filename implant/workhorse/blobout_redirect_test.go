package main

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cyberstrike/cyberstrike/internal/oob"
)

// TestBlobOutboxOOBFollows307PresignedRedirect verifies that the existing
// Workhorse uploader transparently follows the hub's 307 redirect to an
// external presigned object URL while preserving the PUT body and dropping the
// hub bearer token for the cross-host request.
func TestBlobOutboxOOBFollows307PresignedRedirect(t *testing.T) {
	var mu sync.Mutex
	var stored []byte
	storageAuth := ""
	storage := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut {
			http.Error(w, "method", http.StatusMethodNotAllowed)
			return
		}
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		stored = append([]byte(nil), body...)
		storageAuth = r.Header.Get("Authorization")
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer storage.Close()
	hub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut || !strings.HasPrefix(r.URL.Path, "/oob/tid/") {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("Authorization") != "Bearer oob-token" {
			http.Error(w, "bad token", http.StatusForbidden)
			return
		}
		http.Redirect(w, r, storage.URL+"/bucket/key?X-Amz-Signature=test", http.StatusTemporaryRedirect)
	}))
	defer hub.Close()

	key, err := oob.NewTransferKey()
	if err != nil {
		t.Fatal(err)
	}
	plain := bytes.Repeat([]byte("payload-"), 400)
	b := &outboundBlob{
		payload: plain, oobKey: key, oobTransferID: "tid",
		oobEndpoint: hub.URL + "/oob/tid", oobToken: "oob-token",
		oobChunkSize: 60000, oobChunkCount: 1,
	}
	done, err := b.uploadOOB(context.Background(), &http.Client{Timeout: 5 * time.Second}, nil)
	if err != nil || !done || b.oobNextChunk != 1 {
		t.Fatalf("uploadOOB done=%v next=%d err=%v", done, b.oobNextChunk, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if storageAuth != "" {
		t.Fatalf("cross-host redirect leaked hub Authorization header: %q", storageAuth)
	}
	if len(stored) == 0 {
		t.Fatal("storage did not receive sealed chunk body through redirect")
	}
	opened, err := oob.OpenChunk(key, "tid", 0, stored)
	if err != nil || !bytes.Equal(opened, plain) {
		t.Fatalf("sealed chunk decrypt mismatch err=%v len=%d", err, len(opened))
	}
}
