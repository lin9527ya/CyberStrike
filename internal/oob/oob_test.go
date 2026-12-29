package oob

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestZeroKnowledgeSealOpenAndAADBinding(t *testing.T) {
	key, err := NewTransferKey()
	if err != nil {
		t.Fatal(err)
	}
	plain := []byte("sensitive loot chunk")
	blob, err := SealChunk(key, "xfer-1", 3, plain)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(blob, plain) {
		t.Fatal("OOB ciphertext contains plaintext")
	}
	got, err := OpenChunk(key, "xfer-1", 3, blob)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("open failed: %v %q", err, got)
	}
	// Swapping transfer or index must fail AAD authentication.
	if _, err := OpenChunk(key, "xfer-2", 3, blob); err == nil {
		t.Fatal("chunk accepted under wrong transfer id")
	}
	if _, err := OpenChunk(key, "xfer-1", 4, blob); err == nil {
		t.Fatal("chunk accepted under wrong index")
	}
	blob[len(blob)-1] ^= 1
	if _, err := OpenChunk(key, "xfer-1", 3, blob); err == nil {
		t.Fatal("tampered ciphertext opened")
	}
}

func TestHubUploadFetchBurnAndExpiry(t *testing.T) {
	hub := NewHub()
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	hub.Now = func() time.Time { return now }
	ts := httptest.NewServer(hub)
	defer ts.Close()
	key, _ := NewTransferKey()
	data := bytes.Repeat([]byte("0123456789abcdef"), 20000) // 320 KiB
	chunkCount := (len(data) + ChunkSize - 1) / ChunkSize
	offer, err := hub.Offer(ts.URL, chunkCount, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	res, err := Upload(context.Background(), ts.Client(), *offer, key, data)
	if err != nil || res.Blocked || len(res.Completed) != chunkCount || res.Chunks != chunkCount {
		t.Fatalf("upload result = %+v err=%v", res, err)
	}
	fetched, err := Fetch(context.Background(), ts.Client(), *offer, key, chunkCount)
	if err != nil || !bytes.Equal(fetched, data) {
		t.Fatalf("fetch mismatch len=%d err=%v", len(fetched), err)
	}
	// Hub storage is ciphertext only.
	hub.mu.Lock()
	raw := hub.transfers[offer.TransferID].chunks[0]
	hub.mu.Unlock()
	if bytes.Contains(raw, data[:64]) {
		t.Fatal("hub stored plaintext")
	}
	// Bad token is rejected and does not mutate the offer.
	req, _ := http.NewRequest(http.MethodPut, offer.Endpoint+"/0", strings.NewReader("x"))
	req.Header.Set("Authorization", "Bearer wrong")
	resp, err := ts.Client().Do(req)
	if err != nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("bad token status=%v err=%v", resp.StatusCode, err)
	}
	resp.Body.Close()
	// Remote burn removes all chunks.
	req, _ = http.NewRequest(http.MethodDelete, offer.Endpoint, nil)
	req.Header.Set("Authorization", "Bearer "+offer.Token)
	resp, err = ts.Client().Do(req)
	if err != nil || resp.StatusCode != http.StatusNoContent {
		t.Fatalf("burn status=%v err=%v", resp.StatusCode, err)
	}
	resp.Body.Close()
	if _, err := Fetch(context.Background(), ts.Client(), *offer, key, 1); err == nil {
		t.Fatal("chunks remained after remote burn")
	}
	// Expired offer is rejected.
	offer2, _ := hub.Offer(ts.URL, 1, time.Minute)
	now = now.Add(2 * time.Minute)
	req, _ = http.NewRequest(http.MethodPut, offer2.Endpoint+"/0", bytes.NewReader([]byte("abc")))
	req.Header.Set("Authorization", "Bearer "+offer2.Token)
	resp, _ = ts.Client().Do(req)
	if resp == nil || resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expired offer status=%v", resp)
	}
	if resp != nil {
		resp.Body.Close()
	}
	// Expired offers are purged from memory on the next cleanup/offer.
	if got := hub.CleanupExpired(); got == 0 {
		t.Fatal("expired offer was not cleaned up")
	}
	hub.mu.Lock()
	if _, ok := hub.transfers[offer2.TransferID]; ok {
		hub.mu.Unlock()
		t.Fatal("expired offer still retained after CleanupExpired")
	}
	hub.mu.Unlock()
}

func TestAdminOfferHandler(t *testing.T) {
	hub := NewHub()
	ts := httptest.NewServer(hub.AdminOfferHandler("adm"))
	defer ts.Close()
	body := strings.NewReader(`{"chunk_count":3,"ttl_seconds":60}`)
	req, _ := http.NewRequest(http.MethodPost, ts.URL, body)
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("unauth admin status=%v err=%v", resp.StatusCode, err)
	}
	resp.Body.Close()
	req, _ = http.NewRequest(http.MethodPost, ts.URL, strings.NewReader(`{"chunk_count":3,"ttl_seconds":60}`))
	req.Header.Set("Authorization", "Bearer adm")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("admin offer status=%d", resp.StatusCode)
	}
	var offer Offer
	if err := json.NewDecoder(resp.Body).Decode(&offer); err != nil || offer.ChunkCount != 3 || offer.Token == "" {
		t.Fatalf("offer = %+v err=%v", offer, err)
	}
}

func TestUploadBlockedFallbackBitmap(t *testing.T) {
	hub := NewHub()
	var calls atomic.Int32
	blocked := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 3 {
			http.Error(w, "egress blocked", http.StatusForbidden)
			return
		}
		hub.ServeHTTP(w, r)
	}))
	defer blocked.Close()
	key, _ := NewTransferKey()
	offer, err := hub.Offer(blocked.URL, 5, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	data := bytes.Repeat([]byte("z"), ChunkSize*5)
	res, err := Upload(context.Background(), blocked.Client(), *offer, key, data)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Blocked || res.StatusCode != http.StatusForbidden || len(res.Completed) != 2 {
		t.Fatalf("blocked result = %+v", res)
	}
	if calls.Load() != 3 {
		t.Fatalf("blocked upload retried aggressively: calls=%d", calls.Load())
	}
}
