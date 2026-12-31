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
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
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

// ErrQuotaExceeded is returned when an offer or chunk would exceed the
// configured active-offer count, per-offer chunk bound or global stored-byte
// budget.
var ErrQuotaExceeded = errors.New("oob: quota exceeded")

// HubOptions bounds one OOB hub. Zero values select the defaults below;
// negative MaxActiveOffers or MaxTotalBytes disables that bound (not
// recommended for exposed deployments).
type HubOptions struct {
	MaxActiveOffers   int
	MaxTotalBytes     int64
	MaxChunksPerOffer int
	MaxTTL            time.Duration
	DefaultTTL        time.Duration
}

// DefaultHubOptions returns the bounded defaults used by NewHub and OpenHub.
func DefaultHubOptions() HubOptions {
	return HubOptions{
		MaxActiveOffers:   1024,
		MaxTotalBytes:     1 << 30, // 1 GiB of ciphertext chunks
		MaxChunksPerOffer: 16384,
		MaxTTL:            24 * time.Hour,
		DefaultTTL:        30 * time.Minute,
	}
}

func normalizeHubOptions(opts HubOptions) HubOptions {
	def := DefaultHubOptions()
	if opts.MaxActiveOffers == 0 {
		opts.MaxActiveOffers = def.MaxActiveOffers
	}
	if opts.MaxTotalBytes == 0 {
		opts.MaxTotalBytes = def.MaxTotalBytes
	}
	if opts.MaxChunksPerOffer == 0 {
		opts.MaxChunksPerOffer = def.MaxChunksPerOffer
	}
	if opts.MaxTTL == 0 {
		opts.MaxTTL = def.MaxTTL
	}
	if opts.DefaultTTL == 0 {
		opts.DefaultTTL = def.DefaultTTL
	}
	if opts.MaxTTL > 0 && opts.DefaultTTL > opts.MaxTTL {
		opts.DefaultTTL = opts.MaxTTL
	}
	return opts
}

type transferState struct {
	tokenHash  string
	expires    time.Time
	chunkCount int
	chunks     map[uint32][]byte // in-memory mode only
	chunkSizes map[uint32]int64
}

// persistedOffer is the on-disk metadata for one persistent OOB offer. Only
// the SHA-256 hash of the bearer token is stored; chunk ciphertext lives in
// separate chunk-<index>.bin files.
type persistedOffer struct {
	TransferID string    `json:"transfer_id"`
	TokenHash  string    `json:"token_hash"`
	ChunkCount int       `json:"chunk_count"`
	ExpiresAt  time.Time `json:"expires_at"`
}

// Hub is a token-gated HTTP object endpoint for opaque OOB chunks. It can run
// purely in memory (NewHub) or persist offers/chunks under a data directory
// (OpenHub) so pending transfers survive a Teamserver restart.
type Hub struct {
	mu        sync.Mutex
	transfers map[string]*transferState
	Now       func() time.Time
	dir       string
	opts      HubOptions
	usedBytes int64
	backend   ChunkBackend
}

func NewHub() *Hub {
	return NewHubWithOptions(DefaultHubOptions())
}

// NewHubWithOptions creates an in-memory hub with explicit quotas.
func NewHubWithOptions(opts HubOptions) *Hub {
	return newHub("", opts)
}

// NewHubWithBackend creates an in-memory offer hub that stores ciphertext
// chunks in an external backend (for example S3-compatible object storage).
func NewHubWithBackend(opts HubOptions, backend ChunkBackend) *Hub {
	return newHubWithBackend("", opts, backend)
}

func newHub(dir string, opts HubOptions) *Hub {
	return newHubWithBackend(dir, opts, nil)
}

func newHubWithBackend(dir string, opts HubOptions, backend ChunkBackend) *Hub {
	return &Hub{
		transfers: map[string]*transferState{},
		Now:       func() time.Time { return time.Now().UTC() },
		dir:       dir,
		opts:      normalizeHubOptions(opts),
		backend:   backend,
	}
}

// OpenHub opens (or creates) a persistent OOB hub rooted at dir. Existing
// unexpired offers and chunk ciphertext are reloaded; expired or malformed
// offer directories are removed.
func OpenHub(dir string, opts HubOptions) (*Hub, error) {
	return openHub(dir, opts, nil)
}

// OpenHubWithBackend opens a persistent hub whose offer metadata lives under
// dir while ciphertext chunks are stored in backend. The default local chunk
// storage is used only when backend is nil.
func OpenHubWithBackend(dir string, opts HubOptions, backend ChunkBackend) (*Hub, error) {
	return openHub(dir, opts, backend)
}

func openHub(dir string, opts HubOptions, backend ChunkBackend) (*Hub, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("oob: hub directory required")
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(abs, 0o700); err != nil {
		return nil, err
	}
	h := newHubWithBackend(abs, opts, backend)
	entries, err := os.ReadDir(abs)
	if err != nil {
		return nil, err
	}
	now := h.now()
	for _, entry := range entries {
		if !entry.IsDir() || !validTransferID(entry.Name()) {
			continue
		}
		dirPath := filepath.Join(abs, entry.Name())
		metaRaw, readErr := os.ReadFile(filepath.Join(dirPath, "meta.json"))
		if readErr != nil {
			continue
		}
		var meta persistedOffer
		if json.Unmarshal(metaRaw, &meta) != nil || meta.TransferID != entry.Name() ||
			meta.ChunkCount <= 0 || len(meta.TokenHash) != 64 {
			_ = os.RemoveAll(dirPath)
			continue
		}
		if now.After(meta.ExpiresAt) {
			_ = os.RemoveAll(dirPath)
			continue
		}
		st := &transferState{
			tokenHash: meta.TokenHash, expires: meta.ExpiresAt,
			chunkCount: meta.ChunkCount, chunkSizes: map[uint32]int64{},
		}
		chunkEntries, cerr := os.ReadDir(dirPath)
		if cerr != nil {
			_ = os.RemoveAll(dirPath)
			continue
		}
		for _, ce := range chunkEntries {
			if !ce.Type().IsRegular() {
				continue
			}
			idx, ok := parseChunkFilename(ce.Name())
			if !ok || int(idx) >= st.chunkCount {
				continue
			}
			info, ierr := ce.Info()
			if ierr != nil {
				continue
			}
			st.chunkSizes[idx] = info.Size()
			h.usedBytes += info.Size()
		}
		h.transfers[meta.TransferID] = st
	}
	return h, nil
}

func (h *Hub) now() time.Time {
	if h.Now != nil {
		return h.Now()
	}
	return time.Now().UTC()
}

func validTransferID(id string) bool {
	if id == "" || len(id) > 64 {
		return false
	}
	for _, r := range id {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			continue
		}
		return false
	}
	return true
}

func parseChunkFilename(name string) (uint32, bool) {
	if !strings.HasPrefix(name, "chunk-") || !strings.HasSuffix(name, ".bin") {
		return 0, false
	}
	raw := strings.TrimSuffix(strings.TrimPrefix(name, "chunk-"), ".bin")
	idx, err := strconv.ParseUint(raw, 10, 32)
	if err != nil {
		return 0, false
	}
	return uint32(idx), true
}

func chunkFilename(index uint32) string {
	return fmt.Sprintf("chunk-%d.bin", index)
}

func hashOOBToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func (h *Hub) offerDir(id string) string {
	return filepath.Join(h.dir, id)
}

func (h *Hub) persistOfferMetaLocked(id string, st *transferState) error {
	if h.dir == "" {
		return nil
	}
	dir := h.offerDir(id)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	raw, err := json.Marshal(persistedOffer{
		TransferID: id, TokenHash: st.tokenHash, ChunkCount: st.chunkCount, ExpiresAt: st.expires,
	})
	if err != nil {
		return err
	}
	tmp := filepath.Join(dir, "meta.json.tmp")
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, filepath.Join(dir, "meta.json")); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func stateBytes(st *transferState) int64 {
	var total int64
	for _, size := range st.chunkSizes {
		total += size
	}
	return total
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
	opts := h.options()
	if opts.MaxChunksPerOffer > 0 && chunkCount > opts.MaxChunksPerOffer {
		return nil, fmt.Errorf("%w: chunk_count %d exceeds limit %d", ErrQuotaExceeded, chunkCount, opts.MaxChunksPerOffer)
	}
	if opts.MaxTotalBytes > 0 {
		// MaxChunkLen bounds one sealed chunk including nonce/overhead; reject
		// offers whose upper bound alone can never fit the global budget.
		if int64(chunkCount)*int64(MaxChunkLen) > opts.MaxTotalBytes {
			return nil, fmt.Errorf("%w: offer may exceed total byte budget %d", ErrQuotaExceeded, opts.MaxTotalBytes)
		}
	}
	if ttl <= 0 {
		ttl = opts.DefaultTTL
	}
	if opts.MaxTTL > 0 && ttl > opts.MaxTTL {
		return nil, fmt.Errorf("oob: ttl %s exceeds limit %s", ttl, opts.MaxTTL)
	}
	id, err := randomID(12)
	if err != nil {
		return nil, err
	}
	tok, err := randomID(24)
	if err != nil {
		return nil, err
	}
	now := h.now()
	exp := now.Add(ttl)
	h.mu.Lock()
	defer h.mu.Unlock()
	h.cleanupExpiredLocked(now)
	if opts.MaxActiveOffers > 0 && len(h.transfers) >= opts.MaxActiveOffers {
		return nil, fmt.Errorf("%w: active offer limit %d reached", ErrQuotaExceeded, opts.MaxActiveOffers)
	}
	st := &transferState{
		tokenHash: hashOOBToken(tok), expires: exp, chunkCount: chunkCount,
		chunkSizes: map[uint32]int64{},
	}
	if h.dir == "" {
		st.chunks = map[uint32][]byte{}
	}
	if err := h.persistOfferMetaLocked(id, st); err != nil {
		_ = os.RemoveAll(h.offerDir(id))
		return nil, err
	}
	h.transfers[id] = st
	return &Offer{
		TransferID: id, Endpoint: strings.TrimRight(baseURL, "/") + "/oob/" + id, Token: tok,
		ChunkSize: ChunkSize, ChunkCount: chunkCount, ExpiresAt: exp,
	}, nil
}

func (h *Hub) options() HubOptions {
	if h.opts.MaxActiveOffers == 0 && h.opts.MaxTotalBytes == 0 && h.opts.MaxChunksPerOffer == 0 &&
		h.opts.MaxTTL == 0 && h.opts.DefaultTTL == 0 {
		return normalizeHubOptions(HubOptions{})
	}
	return h.opts
}

func (h *Hub) removeStateLocked(id string, st *transferState) {
	if st != nil {
		h.usedBytes -= stateBytes(st)
		if h.usedBytes < 0 {
			h.usedBytes = 0
		}
	}
	delete(h.transfers, id)
	if h.backend != nil && st != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		_ = h.backend.DeleteTransfer(ctx, id, st.chunkCount)
		cancel()
	}
	if h.dir != "" {
		_ = os.RemoveAll(h.offerDir(id))
	}
}

func (h *Hub) cleanupExpiredLocked(now time.Time) int {
	removed := 0
	for id, st := range h.transfers {
		if st == nil || now.After(st.expires) {
			h.removeStateLocked(id, st)
			removed++
		}
	}
	return removed
}

// CleanupExpired removes expired offers and all retained ciphertext chunks.
// It is called automatically on Offer and can also be invoked periodically.
func (h *Hub) CleanupExpired() int {
	now := h.now()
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

func tokenMatches(token, tokenHash string) bool {
	if token == "" || tokenHash == "" {
		return false
	}
	return constantTimeTokenEqual(hashOOBToken(token), tokenHash)
}

func (h *Hub) getChunkLocked(id string, st *transferState, idx uint32) ([]byte, error) {
	if st == nil {
		return nil, os.ErrNotExist
	}
	if h.backend != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		data, err := h.backend.Get(ctx, id, idx)
		if err != nil {
			return nil, err
		}
		if len(data) > MaxChunkLen {
			return nil, fmt.Errorf("%w: remote chunk exceeds max length", ErrQuotaExceeded)
		}
		return data, nil
	}
	if h.dir == "" {
		data, ok := st.chunks[idx]
		if !ok {
			return nil, os.ErrNotExist
		}
		return append([]byte(nil), data...), nil
	}
	return os.ReadFile(filepath.Join(h.offerDir(id), chunkFilename(idx)))
}

func (h *Hub) putChunkLocked(id string, st *transferState, idx uint32, data []byte) error {
	if h.backend != nil {
		return errors.New("oob: external backend uses presigned direct upload")
	}
	oldSize := st.chunkSizes[idx]
	newUsed := h.usedBytes - oldSize + int64(len(data))
	if opts := h.options(); opts.MaxTotalBytes > 0 && newUsed > opts.MaxTotalBytes {
		return fmt.Errorf("%w: stored bytes %d exceeds limit %d", ErrQuotaExceeded, newUsed, opts.MaxTotalBytes)
	}
	if h.dir != "" {
		dir := h.offerDir(id)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
		final := filepath.Join(dir, chunkFilename(idx))
		tmp := final + ".tmp"
		if err := os.WriteFile(tmp, data, 0o600); err != nil {
			_ = os.Remove(tmp)
			return err
		}
		if err := os.Rename(tmp, final); err != nil {
			_ = os.Remove(tmp)
			return err
		}
	} else {
		st.chunks[idx] = append([]byte(nil), data...)
	}
	st.chunkSizes[idx] = int64(len(data))
	h.usedBytes = newUsed
	return nil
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
	if !validTransferID(id) {
		http.Error(w, "offer expired or unknown", http.StatusNotFound)
		return
	}
	now := h.now()
	h.mu.Lock()
	st := h.transfers[id]
	if st == nil || now.After(st.expires) {
		h.mu.Unlock()
		http.Error(w, "offer expired or unknown", http.StatusNotFound)
		return
	}
	auth := bearerToken(r.Header.Get("Authorization"))
	if !tokenMatches(auth, st.tokenHash) {
		h.mu.Unlock()
		http.Error(w, "bad oob token", http.StatusForbidden)
		return
	}
	if len(parts) == 2 && r.Method == http.MethodDelete {
		h.removeStateLocked(id, st)
		h.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if len(parts) != 3 {
		h.mu.Unlock()
		http.Error(w, "bad oob path", http.StatusBadRequest)
		return
	}
	idx, err := strconv.ParseUint(parts[2], 10, 32)
	if err != nil || int(idx) >= st.chunkCount {
		h.mu.Unlock()
		http.Error(w, "bad chunk index", http.StatusBadRequest)
		return
	}
	switch r.Method {
	case http.MethodPut:
		if h.backend != nil {
			ttl := time.Until(st.expires)
			if ttl > 15*time.Minute {
				ttl = 15 * time.Minute
			}
			if ttl < time.Second {
				ttl = time.Second
			}
			presigned, presignErr := h.backend.PresignPut(context.Background(), id, uint32(idx), ttl)
			h.mu.Unlock()
			if presignErr != nil {
				http.Error(w, "oob direct upload signing failed", http.StatusInternalServerError)
				return
			}
			w.Header().Set("Location", presigned)
			w.Header().Set("X-CS-OOB-Direct", h.backend.Name())
			w.WriteHeader(http.StatusTemporaryRedirect)
			return
		}
		data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxChunkLen))
		if err != nil || len(data) == 0 || len(data) > MaxChunkLen {
			h.mu.Unlock()
			http.Error(w, "bad chunk body", http.StatusRequestEntityTooLarge)
			return
		}
		if now.After(st.expires) {
			h.mu.Unlock()
			http.Error(w, "offer expired", http.StatusNotFound)
			return
		}
		if err := h.putChunkLocked(id, st, uint32(idx), data); err != nil {
			h.mu.Unlock()
			if errors.Is(err, ErrQuotaExceeded) {
				http.Error(w, "oob storage quota exceeded", http.StatusRequestEntityTooLarge)
				return
			}
			http.Error(w, "chunk store failed", http.StatusInternalServerError)
			return
		}
		h.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	case http.MethodGet:
		if now.After(st.expires) {
			h.mu.Unlock()
			http.Error(w, "offer expired", http.StatusNotFound)
			return
		}
		data, getErr := h.getChunkLocked(id, st, uint32(idx))
		h.mu.Unlock()
		if getErr != nil {
			if errors.Is(getErr, os.ErrNotExist) {
				http.Error(w, "chunk not found", http.StatusNotFound)
				return
			}
			http.Error(w, "chunk read failed", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(data)
	default:
		h.mu.Unlock()
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// HasTransfer reports whether an unexpired offer with id currently exists.
func (h *Hub) HasTransfer(id string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	st := h.transfers[id]
	return st != nil && !h.now().After(st.expires)
}

// FetchChunks returns copies of every uploaded chunk for an unexpired offer
// after validating the bearer token. Missing chunks fail with an error so the
// caller can fall back to the in-band blob path.
func (h *Hub) FetchChunks(id, token string) ([][]byte, error) {
	now := h.now()
	h.mu.Lock()
	defer h.mu.Unlock()
	st := h.transfers[id]
	if st == nil || now.After(st.expires) {
		return nil, errors.New("oob: offer expired or unknown")
	}
	if !tokenMatches(token, st.tokenHash) {
		return nil, errors.New("oob: bad token")
	}
	out := make([][]byte, st.chunkCount)
	for i := 0; i < st.chunkCount; i++ {
		data, err := h.getChunkLocked(id, st, uint32(i))
		if err != nil {
			return nil, fmt.Errorf("oob: missing chunk %d", i)
		}
		out[i] = data
	}
	return out, nil
}

// DeleteTransfer is the "remote burn" step after the server pulls and
// verifies all chunks.
func (h *Hub) DeleteTransfer(id string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	st := h.transfers[id]
	h.removeStateLocked(id, st)
}

// Summary is safe metadata about an active OOB offer (never includes token or
// chunk payloads).
type Summary struct {
	TransferID    string    `json:"transfer_id"`
	ChunkCount    int       `json:"chunk_count"`
	UploadedBytes int64     `json:"uploaded_bytes"`
	ExpiresAt     time.Time `json:"expires_at"`
}

// UsageStats exposes bounded quota usage for the data-plane view (never tokens).
type UsageStats struct {
	ActiveOffers    int    `json:"active_offers"`
	MaxActiveOffers int    `json:"max_active_offers"`
	UsedBytes       int64  `json:"used_bytes"`
	MaxTotalBytes   int64  `json:"max_total_bytes"`
	Persistent      bool   `json:"persistent"`
	Remote          bool   `json:"remote,omitempty"`
	Backend         string `json:"backend,omitempty"`
}

// Usage returns a point-in-time quota snapshot.
func (h *Hub) Usage() UsageStats {
	now := h.now()
	h.mu.Lock()
	defer h.mu.Unlock()
	h.cleanupExpiredLocked(now)
	opts := h.options()
	stats := UsageStats{
		ActiveOffers: len(h.transfers), MaxActiveOffers: opts.MaxActiveOffers,
		UsedBytes: h.usedBytes, MaxTotalBytes: opts.MaxTotalBytes, Persistent: h.dir != "",
	}
	if h.backend != nil {
		stats.Remote = true
		stats.Backend = h.backend.Name()
	}
	return stats
}

// ActiveOffers returns a snapshot of non-expired OOB offers sorted by expiry.
func (h *Hub) ActiveOffers() []Summary {
	now := h.now()
	h.mu.Lock()
	h.cleanupExpiredLocked(now)
	defer h.mu.Unlock()
	out := make([]Summary, 0, len(h.transfers))
	for id, st := range h.transfers {
		if st == nil || now.After(st.expires) {
			continue
		}
		out = append(out, Summary{
			TransferID: id, ChunkCount: st.chunkCount,
			UploadedBytes: stateBytes(st), ExpiresAt: st.expires,
		})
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
