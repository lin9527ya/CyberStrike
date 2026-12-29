// Package oob implements the M2 OOB data-plane primitives: zero-knowledge
// chunk encryption (XChaCha20-Poly1305 with transferID||chunkIndex as AAD)
// plus a presigned-token HTTP hub used for out-of-band file chunks. The hub
// only ever stores/returns ciphertext; the transfer key never leaves the
// control channel / client.
package oob

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	ChunkSize   = 64 << 10
	MaxChunkLen = ChunkSize + chacha20poly1305.Overhead + chacha20poly1305.NonceSizeX
)

func NewTransferKey() ([]byte, error) {
	key := make([]byte, chacha20poly1305.KeySize)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	return key, nil
}

func chunkAAD(transferID string, index uint32) []byte {
	return []byte("cyberstrike-oob-v1|" + transferID + "|" + strconv.FormatUint(uint64(index), 10))
}

// SealChunk encrypts one plaintext chunk for a transfer. The returned blob is
// nonce || AEAD ciphertext; index/transfer binding makes chunk swapping and
// replay detectable by OpenChunk.
func SealChunk(key []byte, transferID string, index uint32, plaintext []byte) ([]byte, error) {
	if len(key) != chacha20poly1305.KeySize {
		return nil, errors.New("oob: key must be 32 bytes")
	}
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, chacha20poly1305.NonceSizeX)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	out := append(nonce, aead.Seal(nil, nonce, plaintext, chunkAAD(transferID, index))...)
	return out, nil
}

func OpenChunk(key []byte, transferID string, index uint32, blob []byte) ([]byte, error) {
	if len(key) != chacha20poly1305.KeySize || len(blob) < chacha20poly1305.NonceSizeX+chacha20poly1305.Overhead {
		return nil, errors.New("oob: invalid key or chunk")
	}
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	nonce := blob[:chacha20poly1305.NonceSizeX]
	return aead.Open(nil, nonce, blob[chacha20poly1305.NonceSizeX:], chunkAAD(transferID, index))
}

type Offer struct {
	TransferID string    `json:"transfer_id"`
	Endpoint   string    `json:"endpoint"`
	Token      string    `json:"token"`
	ChunkSize  int       `json:"chunk_size"`
	ChunkCount int       `json:"chunk_count"`
	ExpiresAt  time.Time `json:"expires_at"`
}

type transferState struct {
	token      string
	expires    time.Time
	chunkCount int
	chunks     map[uint32][]byte
}

// Hub is a token-gated HTTP object endpoint for opaque OOB chunks.
type Hub struct {
	mu        sync.Mutex
	transfers map[string]*transferState
	Now       func() time.Time
}

func NewHub() *Hub {
	return &Hub{transfers: map[string]*transferState{}, Now: func() time.Time { return time.Now().UTC() }}
}

func randomID(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// Offer creates a short-lived, single-transfer object namespace. The returned
// token is only valid for PUT/GET/DELETE of that transfer's chunks.
func (h *Hub) Offer(baseURL string, chunkCount int, ttl time.Duration) (*Offer, error) {
	if chunkCount <= 0 {
		return nil, errors.New("oob: chunk_count must be positive")
	}
	if ttl <= 0 {
		ttl = 30 * time.Minute
	}
	id, err := randomID(12)
	if err != nil {
		return nil, err
	}
	tok, err := randomID(24)
	if err != nil {
		return nil, err
	}
	exp := h.Now().Add(ttl)
	h.mu.Lock()
	h.cleanupExpiredLocked(h.Now())
	h.transfers[id] = &transferState{token: tok, expires: exp, chunkCount: chunkCount, chunks: map[uint32][]byte{}}
	h.mu.Unlock()
	return &Offer{
		TransferID: id, Endpoint: strings.TrimRight(baseURL, "/") + "/oob/" + id, Token: tok,
		ChunkSize: ChunkSize, ChunkCount: chunkCount, ExpiresAt: exp,
	}, nil
}

func (h *Hub) cleanupExpiredLocked(now time.Time) int {
	removed := 0
	for id, st := range h.transfers {
		if st == nil || now.After(st.expires) {
			delete(h.transfers, id)
			removed++
		}
	}
	return removed
}

// CleanupExpired removes expired offers and all retained ciphertext chunks.
// It is called automatically on Offer and can also be invoked periodically.
func (h *Hub) CleanupExpired() int {
	now := h.Now()
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.cleanupExpiredLocked(now)
}

func bearerToken(header string) string {
	header = strings.TrimSpace(header)
	if len(header) >= 7 && strings.EqualFold(header[:7], "Bearer ") {
		return strings.TrimSpace(header[7:])
	}
	return ""
}

func constantTimeTokenEqual(got, want string) bool {
	if got == "" || want == "" || len(got) != len(want) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

func (h *Hub) state(id string) *transferState {
	h.mu.Lock()
	defer h.mu.Unlock()
	st := h.transfers[id]
	if st == nil || h.Now().After(st.expires) {
		return nil
	}
	return st
}

// ServeHTTP handles PUT/GET/DELETE /oob/<transfer>/<index> with a bearer
// token header. Chunk payloads are size-capped and never interpreted.
func (h *Hub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if len(parts) < 2 || parts[0] != "oob" {
		http.NotFound(w, r)
		return
	}
	id := parts[1]
	h.mu.Lock()
	st := h.transfers[id]
	h.mu.Unlock()
	if st == nil || h.Now().After(st.expires) {
		http.Error(w, "offer expired or unknown", http.StatusNotFound)
		return
	}
	auth := bearerToken(r.Header.Get("Authorization"))
	if !constantTimeTokenEqual(auth, st.token) {
		http.Error(w, "bad oob token", http.StatusForbidden)
		return
	}
	if len(parts) == 2 && r.Method == http.MethodDelete {
		h.mu.Lock()
		delete(h.transfers, id)
		h.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if len(parts) != 3 {
		http.Error(w, "bad oob path", http.StatusBadRequest)
		return
	}
	idx, err := strconv.ParseUint(parts[2], 10, 32)
	if err != nil || int(idx) >= st.chunkCount {
		http.Error(w, "bad chunk index", http.StatusBadRequest)
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if st, ok := h.transfers[id]; !ok || h.Now().After(st.expires) {
		http.Error(w, "offer expired", http.StatusNotFound)
		return
	}
	switch r.Method {
	case http.MethodPut:
		data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxChunkLen))
		if err != nil || len(data) == 0 || len(data) > MaxChunkLen {
			http.Error(w, "bad chunk body", http.StatusRequestEntityTooLarge)
			return
		}
		st.chunks[uint32(idx)] = data
		w.WriteHeader(http.StatusNoContent)
	case http.MethodGet:
		data, ok := st.chunks[uint32(idx)]
		if !ok {
			http.Error(w, "chunk not found", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(data)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// HasTransfer reports whether an unexpired offer with id currently exists.
func (h *Hub) HasTransfer(id string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	st := h.transfers[id]
	return st != nil && !h.Now().After(st.expires)
}

// FetchChunks returns copies of every uploaded chunk for an unexpired offer
// after validating the bearer token. Missing chunks fail with an error so the
// caller can fall back to the in-band blob path.
func (h *Hub) FetchChunks(id, token string) ([][]byte, error) {
	now := h.Now()
	h.mu.Lock()
	defer h.mu.Unlock()
	st := h.transfers[id]
	if st == nil || now.After(st.expires) {
		return nil, errors.New("oob: offer expired or unknown")
	}
	if !constantTimeTokenEqual(token, st.token) {
		return nil, errors.New("oob: bad token")
	}
	out := make([][]byte, st.chunkCount)
	for i := 0; i < st.chunkCount; i++ {
		data, ok := st.chunks[uint32(i)]
		if !ok {
			return nil, fmt.Errorf("oob: missing chunk %d", i)
		}
		out[i] = append([]byte(nil), data...)
	}
	return out, nil
}

// DeleteTransfer is the "remote burn" step after the server pulls and
// verifies all chunks.
func (h *Hub) DeleteTransfer(id string) {
	h.mu.Lock()
	delete(h.transfers, id)
	h.mu.Unlock()
}

// Summary is safe metadata about an active OOB offer (never includes token or
// chunk payloads).
type Summary struct {
	TransferID string    `json:"transfer_id"`
	ChunkCount int       `json:"chunk_count"`
	ExpiresAt  time.Time `json:"expires_at"`
}

// ActiveOffers returns a snapshot of non-expired OOB offers sorted by expiry.
func (h *Hub) ActiveOffers() []Summary {
	now := h.Now()
	h.mu.Lock()
	h.cleanupExpiredLocked(now)
	defer h.mu.Unlock()
	out := make([]Summary, 0, len(h.transfers))
	for id, st := range h.transfers {
		if st == nil || now.After(st.expires) {
			continue
		}
		out = append(out, Summary{TransferID: id, ChunkCount: st.chunkCount, ExpiresAt: st.expires})
	}
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j].ExpiresAt.Before(out[j-1].ExpiresAt); j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

// TransferResult is the client-side upload outcome. Completed lists chunk
// indices successfully placed before any failure, so the caller can resume
// through the in-band bitmap SACK path when OOB egress is blocked.
type TransferResult struct {
	TransferID string `json:"transfer_id"`
	Completed  []int  `json:"completed"`
	Chunks     int    `json:"chunks"`
	Blocked    bool   `json:"blocked"`
	StatusCode int    `json:"status_code,omitempty"`
	Error      string `json:"error,omitempty"`
}

// Upload encrypts data locally and PUTs chunks to an OOB hub. On transport or
// HTTP failure it stops immediately and reports Blocked so the caller can
// fall back (no retry storm).
func Upload(ctx context.Context, client *http.Client, offer Offer, key []byte, data []byte) (TransferResult, error) {
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	res := TransferResult{TransferID: offer.TransferID}
	chunkSize := offer.ChunkSize
	if chunkSize <= 0 {
		chunkSize = ChunkSize
	}
	for i := 0; i*chunkSize < len(data); i++ {
		start := i * chunkSize
		end := start + chunkSize
		if end > len(data) {
			end = len(data)
		}
		blob, err := SealChunk(key, offer.TransferID, uint32(i), data[start:end])
		if err != nil {
			return res, err
		}
		url := fmt.Sprintf("%s/%d", strings.TrimRight(offer.Endpoint, "/"), i)
		req, err := http.NewRequestWithContext(ctx, http.MethodPut, url, bytes.NewReader(blob))
		if err != nil {
			return res, err
		}
		req.Header.Set("Authorization", "Bearer "+offer.Token)
		req.Header.Set("Content-Type", "application/octet-stream")
		resp, err := client.Do(req)
		if err != nil {
			res.Blocked = true
			res.Error = err.Error()
			return res, nil
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
		_ = resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			res.Blocked = true
			res.StatusCode = resp.StatusCode
			res.Error = fmt.Sprintf("oob PUT status %d", resp.StatusCode)
			return res, nil
		}
		res.Completed = append(res.Completed, i)
		res.Chunks++
	}
	return res, nil
}

// Fetch decrypts an entire transfer from the hub and verifies every chunk.
func Fetch(ctx context.Context, client *http.Client, offer Offer, key []byte, expectedChunks int) ([]byte, error) {
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	var out bytes.Buffer
	chunkSize := offer.ChunkSize
	if chunkSize <= 0 {
		chunkSize = ChunkSize
	}
	for i := 0; i < expectedChunks; i++ {
		url := fmt.Sprintf("%s/%d", strings.TrimRight(offer.Endpoint, "/"), i)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+offer.Token)
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		blob, readErr := io.ReadAll(io.LimitReader(resp.Body, MaxChunkLen+1))
		_ = resp.Body.Close()
		if readErr != nil {
			return nil, readErr
		}
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("oob GET chunk %d: status %d", i, resp.StatusCode)
		}
		plain, err := OpenChunk(key, offer.TransferID, uint32(i), blob)
		if err != nil {
			return nil, fmt.Errorf("oob chunk %d decrypt/AAD check: %w", i, err)
		}
		if len(plain) > chunkSize {
			return nil, errors.New("oob: decrypted chunk exceeds chunk_size")
		}
		out.Write(plain)
	}
	return out.Bytes(), nil
}

// OfferJSON round-trips an offer for control-channel delivery (the key is
// deliberately not part of Offer and must travel inside the encrypted L2/L3
// control channel separately).
func (o Offer) JSON() ([]byte, error) { return json.Marshal(o) }

// AdminOfferHandler exposes a lab/lab-orchestrator endpoint that creates
// time-limited offers. It is protected by a separate admin bearer token and
// never returns or handles the transfer encryption key.
func (h *Hub) AdminOfferHandler(adminToken string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		auth := bearerToken(r.Header.Get("Authorization"))
		if adminToken == "" || !constantTimeTokenEqual(auth, adminToken) {
			http.Error(w, "bad admin token", http.StatusForbidden)
			return
		}
		var req struct {
			ChunkCount int    `json:"chunk_count"`
			TTLSeconds int    `json:"ttl_seconds"`
			BaseURL    string `json:"base_url"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		base := req.BaseURL
		if base == "" {
			scheme := "http"
			if r.TLS != nil || strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https") {
				scheme = "https"
			}
			base = scheme + "://" + r.Host
		}
		offer, err := h.Offer(base, req.ChunkCount, time.Duration(req.TTLSeconds)*time.Second)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(offer)
	}
}
