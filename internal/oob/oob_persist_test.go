package oob

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func oobPutRaw(t *testing.T, endpoint, token string, idx int, data []byte) int {
	t.Helper()
	req, err := http.NewRequest(http.MethodPut, endpoint+"/"+strconv.Itoa(idx), bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	return resp.StatusCode
}

func strconvItoa(i int) string {
	return strings.TrimSpace(strings.Join([]string{string(rune('0' + i))}, ""))
}

func TestPersistentHubSurvivesRestartAndBurn(t *testing.T) {
	dir := t.TempDir()
	opts := DefaultHubOptions()
	hub, err := OpenHub(dir, opts)
	if err != nil {
		t.Fatalf("OpenHub: %v", err)
	}
	ts := httptest.NewServer(hub)
	key, _ := NewTransferKey()
	offer, err := hub.Offer(ts.URL, 2, time.Hour)
	if err != nil {
		t.Fatalf("Offer: %v", err)
	}
	chunk0, _ := SealChunk(key, offer.TransferID, 0, []byte("first-sealed-chunk"))
	chunk1, _ := SealChunk(key, offer.TransferID, 1, []byte("second-sealed-chunk"))
	if code := oobPutRaw(t, offer.Endpoint, offer.Token, 0, chunk0); code != http.StatusNoContent {
		t.Fatalf("PUT chunk0 status=%d", code)
	}
	if code := oobPutRaw(t, offer.Endpoint, offer.Token, 1, chunk1); code != http.StatusNoContent {
		t.Fatalf("PUT chunk1 status=%d", code)
	}
	ts.Close()

	// Metadata holds only the token hash and no plaintext bearer token.
	metaRaw, err := os.ReadFile(filepath.Join(dir, offer.TransferID, "meta.json"))
	if err != nil {
		t.Fatalf("read meta: %v", err)
	}
	var meta persistedOffer
	if err := json.Unmarshal(metaRaw, &meta); err != nil {
		t.Fatalf("decode meta: %v", err)
	}
	if meta.TokenHash != hashOOBToken(offer.Token) || meta.ChunkCount != 2 {
		t.Fatalf("persisted meta = %+v", meta)
	}
	if bytes.Contains(metaRaw, []byte(offer.Token)) || strings.Contains(string(metaRaw), offer.Token) {
		t.Fatal("meta.json persisted plaintext OOB token")
	}
	if _, err := os.Stat(filepath.Join(dir, offer.TransferID, "chunk-0.bin")); err != nil {
		t.Fatalf("chunk file missing: %v", err)
	}

	// A restarted hub reloads metadata and chunks and still validates the token.
	hub2, err := OpenHub(dir, opts)
	if err != nil {
		t.Fatalf("reopen hub: %v", err)
	}
	if !hub2.HasTransfer(offer.TransferID) {
		t.Fatal("reopened hub lost unexpired offer")
	}
	offers := hub2.ActiveOffers()
	if len(offers) != 1 || offers[0].TransferID != offer.TransferID || offers[0].UploadedBytes != int64(len(chunk0)+len(chunk1)) {
		t.Fatalf("reopened ActiveOffers = %+v", offers)
	}
	usage := hub2.Usage()
	if !usage.Persistent || usage.ActiveOffers != 1 || usage.UsedBytes != int64(len(chunk0)+len(chunk1)) {
		t.Fatalf("reopened Usage = %+v", usage)
	}
	if _, err := hub2.FetchChunks(offer.TransferID, "wrong-token"); err == nil {
		t.Fatal("reopened hub accepted wrong token")
	}
	chunks, err := hub2.FetchChunks(offer.TransferID, offer.Token)
	if err != nil || len(chunks) != 2 || !bytes.Equal(chunks[0], chunk0) || !bytes.Equal(chunks[1], chunk1) {
		t.Fatalf("reopened FetchChunks len=%d err=%v", len(chunks), err)
	}
	hub2.DeleteTransfer(offer.TransferID)
	if _, err := os.Stat(filepath.Join(dir, offer.TransferID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("burned offer directory still exists: %v", err)
	}
	hub3, err := OpenHub(dir, opts)
	if err != nil {
		t.Fatal(err)
	}
	if len(hub3.ActiveOffers()) != 0 || hub3.Usage().UsedBytes != 0 {
		t.Fatalf("burned offer reloaded: offers=%+v usage=%+v", hub3.ActiveOffers(), hub3.Usage())
	}
}

func TestHubQuotasAndTTLBounds(t *testing.T) {
	opts := HubOptions{
		MaxActiveOffers: 1, MaxTotalBytes: int64(MaxChunkLen) * 4,
		MaxChunksPerOffer: 2, MaxTTL: time.Hour, DefaultTTL: time.Minute,
	}
	hub := NewHubWithOptions(opts)
	if _, err := hub.Offer("http://x", 3, time.Minute); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("too many chunks err=%v, want ErrQuotaExceeded", err)
	}
	if _, err := hub.Offer("http://x", 1, 2*time.Hour); err == nil {
		t.Fatal("ttl above max accepted")
	}
	first, err := hub.Offer("http://x", 2, 0)
	if err != nil {
		t.Fatalf("first offer: %v", err)
	}
	if !first.ExpiresAt.After(time.Now().Add(30 * time.Second)) {
		t.Fatalf("default ttl not applied: %v", first.ExpiresAt)
	}
	if _, err := hub.Offer("http://x", 1, time.Minute); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("second active offer err=%v, want ErrQuotaExceeded", err)
	}
	hub.DeleteTransfer(first.TransferID)
	if _, err := hub.Offer("http://x", 1, time.Minute); err != nil {
		t.Fatalf("offer after burn: %v", err)
	}

	// Byte budget: two single-chunk offers cannot jointly exceed MaxTotalBytes.
	byteOpts := HubOptions{
		MaxActiveOffers: 4, MaxTotalBytes: int64(MaxChunkLen) + 100,
		MaxChunksPerOffer: 4, MaxTTL: time.Hour, DefaultTTL: time.Minute,
	}
	byteHub := NewHubWithOptions(byteOpts)
	ts := httptest.NewServer(byteHub)
	defer ts.Close()
	o1, err := byteHub.Offer(ts.URL, 1, time.Minute)
	if err != nil {
		t.Fatalf("offer1: %v", err)
	}
	o2, err := byteHub.Offer(ts.URL, 1, time.Minute)
	if err != nil {
		t.Fatalf("offer2: %v", err)
	}
	big := bytes.Repeat([]byte{0xAB}, MaxChunkLen)
	if code := oobPutRaw(t, o1.Endpoint, o1.Token, 0, big); code != http.StatusNoContent {
		t.Fatalf("big chunk status=%d", code)
	}
	over := bytes.Repeat([]byte{0xCD}, 101)
	if code := oobPutRaw(t, o2.Endpoint, o2.Token, 0, over); code != http.StatusRequestEntityTooLarge {
		t.Fatalf("quota PUT status=%d, want 413", code)
	}
	if byteHub.Usage().UsedBytes != int64(MaxChunkLen) {
		t.Fatalf("used bytes after rejected PUT = %d", byteHub.Usage().UsedBytes)
	}
	// Replacing an existing chunk adjusts the accounted size.
	small := bytes.Repeat([]byte{0xEF}, 10)
	if code := oobPutRaw(t, o1.Endpoint, o1.Token, 0, small); code != http.StatusNoContent {
		t.Fatalf("replace chunk status=%d", code)
	}
	if byteHub.Usage().UsedBytes != 10 {
		t.Fatalf("used bytes after replacement = %d, want 10", byteHub.Usage().UsedBytes)
	}
	if code := oobPutRaw(t, o2.Endpoint, o2.Token, 0, bytes.Repeat([]byte{0x77}, 50)); code != http.StatusNoContent {
		t.Fatalf("put after shrinking status=%d", code)
	}
}

func TestPersistentHubCleanupRemovesExpiredFiles(t *testing.T) {
	dir := t.TempDir()
	hub, err := OpenHub(dir, DefaultHubOptions())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	hub.Now = func() time.Time { return now }
	ts := httptest.NewServer(hub)
	offer, err := hub.Offer(ts.URL, 1, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := NewTransferKey()
	sealed, _ := SealChunk(key, offer.TransferID, 0, []byte("expiring"))
	if code := oobPutRaw(t, offer.Endpoint, offer.Token, 0, sealed); code != http.StatusNoContent {
		t.Fatalf("PUT status=%d", code)
	}
	ts.Close()
	if _, err := os.Stat(filepath.Join(dir, offer.TransferID)); err != nil {
		t.Fatalf("offer dir missing before expiry: %v", err)
	}
	now = now.Add(2 * time.Minute)
	if removed := hub.CleanupExpired(); removed != 1 {
		t.Fatalf("CleanupExpired removed=%d, want 1", removed)
	}
	if _, err := os.Stat(filepath.Join(dir, offer.TransferID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expired offer dir still exists: %v", err)
	}
	if hub.Usage().UsedBytes != 0 {
		t.Fatalf("used bytes after expiry = %d", hub.Usage().UsedBytes)
	}
}
