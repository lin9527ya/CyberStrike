package server

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/flynn/noise"

	"github.com/cyberstrike/cyberstrike/internal/envelope"
	"github.com/cyberstrike/cyberstrike/internal/gateway"
	"github.com/cyberstrike/cyberstrike/internal/noisechan"
	"github.com/cyberstrike/cyberstrike/internal/serverkey"
)

var (
	errServerKeyColdRootMissing  = errors.New("cold-root public key is not configured on the Teamserver (--cold-root-pubkey)")
	errServerKeyNoPending        = errors.New("no pending server key rotation; prepare a rotation first")
	errServerKeyPendingMismatch  = errors.New("rotation epoch or public key does not match the prepared pending key")
	errServerKeyBadSignature     = errors.New("cold-root signature verification failed")
	errServerKeyPreviousActive   = errors.New("previous server key epoch must be retired before starting another rotation")
	errServerKeyNoPrevious       = errors.New("no previous server key epoch to retire")
	errServerKeyWrongPrevious    = errors.New("requested epoch is not the previous server key epoch")
	errServerKeyGraceNotElapsed  = errors.New("previous server key retirement grace period has not elapsed")
	errServerKeySessionsActive   = errors.New("sessions still use the previous server key epoch")
)

type serverKeySlot struct {
	Epoch       uint32
	Key         noise.DHKey
	Signature   []byte
	AnnouncedAt time.Time
	RetireAfter time.Time
}

type serverKeySlotFile struct {
	Epoch       uint32 `json:"epoch"`
	PrivateKey  string `json:"private_key"`
	PublicKey   string `json:"public_key"`
	Signature   string `json:"signature,omitempty"`
	AnnouncedAt int64  `json:"announced_at,omitempty"`
	RetireAfter int64  `json:"retire_after,omitempty"`
}

type serverKeyRetiredFile struct {
	Epoch     uint32 `json:"epoch"`
	PublicKey string `json:"public_key"`
	RetiredAt int64  `json:"retired_at"`
}

// serverKeyFile is the persisted key ring. Existing single-key files use the
// legacy top-level private_key/public_key fields and are migrated on load.
type serverKeyFile struct {
	PrivateKey string                 `json:"private_key,omitempty"`
	PublicKey  string                 `json:"public_key,omitempty"`
	ServerID   string                 `json:"server_id,omitempty"`
	Current    *serverKeySlotFile     `json:"current,omitempty"`
	Previous   *serverKeySlotFile     `json:"previous,omitempty"`
	Pending    *serverKeySlotFile     `json:"pending,omitempty"`
	Retired    []serverKeyRetiredFile `json:"retired,omitempty"`
}

// serverKeyRing manages the Teamserver static Noise_IK keys: the current key
// (used by new payloads and announced to existing sessions after rotation),
// an optional previous key kept during the grace period, and an optional
// prepared pending key waiting for a cold-root signature.
type serverKeyRing struct {
	mu       sync.RWMutex
	path     string
	env      *envelope.Envelope
	serverID string
	current  serverKeySlot
	previous *serverKeySlot
	pending  *serverKeySlot
	retired  []serverKeyRetiredFile
	now      func() time.Time
}

type serverKeyRingStatus struct {
	CurrentEpoch        uint32
	CurrentPublic       []byte
	CurrentAnnouncedAt  time.Time
	PreviousEpoch       uint32
	PreviousPublic      []byte
	PreviousAnnouncedAt time.Time
	PreviousRetireAfter time.Time
	PendingEpoch        uint32
	PendingPublic       []byte
}

func cloneKey(k noise.DHKey) noise.DHKey {
	return noise.DHKey{
		Private: append([]byte(nil), k.Private...),
		Public:  append([]byte(nil), k.Public...),
	}
}

func decodeServerKeySlot(slot serverKeySlotFile) (serverKeySlot, error) {
	priv, err := base64.StdEncoding.DecodeString(slot.PrivateKey)
	if err != nil {
		return serverKeySlot{}, fmt.Errorf("decode private key: %w", err)
	}
	pub, err := base64.StdEncoding.DecodeString(slot.PublicKey)
	if err != nil {
		return serverKeySlot{}, fmt.Errorf("decode public key: %w", err)
	}
	if len(priv) != 32 || len(pub) != 32 {
		return serverKeySlot{}, errors.New("server key has wrong key length")
	}
	epoch := slot.Epoch
	if epoch == 0 {
		epoch = 1
	}
	var sig []byte
	if slot.Signature != "" {
		sig, err = base64.StdEncoding.DecodeString(slot.Signature)
		if err != nil {
			return serverKeySlot{}, fmt.Errorf("decode signature: %w", err)
		}
	}
	out := serverKeySlot{
		Epoch: epoch,
		Key:   noise.DHKey{Private: priv, Public: pub},
		// Preserve nil for empty signatures so announcement checks stay simple.
		Signature: sig,
	}
	if slot.AnnouncedAt > 0 {
		out.AnnouncedAt = time.UnixMilli(slot.AnnouncedAt).UTC()
	}
	if slot.RetireAfter > 0 {
		out.RetireAfter = time.UnixMilli(slot.RetireAfter).UTC()
	}
	return out, nil
}

func encodeServerKeySlot(slot serverKeySlot) *serverKeySlotFile {
	out := &serverKeySlotFile{
		Epoch:      slot.Epoch,
		PrivateKey: base64.StdEncoding.EncodeToString(slot.Key.Private),
		PublicKey:  base64.StdEncoding.EncodeToString(slot.Key.Public),
	}
	if len(slot.Signature) > 0 {
		out.Signature = base64.StdEncoding.EncodeToString(slot.Signature)
	}
	if !slot.AnnouncedAt.IsZero() {
		out.AnnouncedAt = slot.AnnouncedAt.UnixMilli()
	}
	if !slot.RetireAfter.IsZero() {
		out.RetireAfter = slot.RetireAfter.UnixMilli()
	}
	return out
}

// loadOrCreateServerKeyRing loads the dual-slot key ring from path. When env
// is non-nil the file must already be sealed (the caller selects the sealed
// path); new files are sealed before writing. Legacy single-key files are
// migrated to the new format on load and the server identity is derived from
// the first key exactly as before, then persisted to stay stable across
// rotations.
func loadOrCreateServerKeyRing(path string, env *envelope.Envelope) (*serverKeyRing, error) {
	ring := &serverKeyRing{path: path, env: env, now: func() time.Time { return time.Now().UTC() }}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		key, genErr := noisechan.GenerateStatic()
		if genErr != nil {
			return nil, genErr
		}
		ring.current = serverKeySlot{Epoch: 1, Key: key}
		ring.serverID = serverID(key.Public)
		if saveErr := ring.persistLocked(); saveErr != nil {
			return nil, saveErr
		}
		return ring, nil
	}
	if err != nil {
		return nil, fmt.Errorf("server: read server key: %w", err)
	}
	plain := data
	if env != nil {
		opened, openErr := env.Open(data)
		if openErr != nil {
			return nil, fmt.Errorf("server: open sealed server key: %w", openErr)
		}
		defer clear(opened)
		plain = opened
	}
	var f serverKeyFile
	if err := json.Unmarshal(plain, &f); err != nil {
		return nil, fmt.Errorf("server: parse server key: %w", err)
	}
	if f.Current != nil {
		current, err := decodeServerKeySlot(*f.Current)
		if err != nil {
			return nil, fmt.Errorf("server: parse current server key: %w", err)
		}
		ring.current = current
		if f.Previous != nil {
			previous, err := decodeServerKeySlot(*f.Previous)
			if err != nil {
				return nil, fmt.Errorf("server: parse previous server key: %w", err)
			}
			if previous.Epoch >= current.Epoch {
				return nil, errors.New("server: previous server key epoch must be lower than current")
			}
			ring.previous = &previous
		}
		if f.Pending != nil {
			pending, err := decodeServerKeySlot(*f.Pending)
			if err != nil {
				return nil, fmt.Errorf("server: parse pending server key: %w", err)
			}
			if pending.Epoch <= current.Epoch {
				return nil, errors.New("server: pending server key epoch must be higher than current")
			}
			ring.pending = &pending
		}
		ring.retired = append([]serverKeyRetiredFile(nil), f.Retired...)
		ring.serverID = strings.TrimSpace(f.ServerID)
		if ring.serverID == "" {
			ring.serverID = serverID(current.Key.Public)
		}
		return ring, nil
	}
	// Legacy single-key format: root private_key/public_key, implicitly epoch 1.
	if strings.TrimSpace(f.PrivateKey) == "" || strings.TrimSpace(f.PublicKey) == "" {
		return nil, errors.New("server: server key file has no key slots")
	}
	current, err := decodeServerKeySlot(serverKeySlotFile{Epoch: 1, PrivateKey: f.PrivateKey, PublicKey: f.PublicKey})
	if err != nil {
		return nil, fmt.Errorf("server: parse legacy server key: %w", err)
	}
	ring.current = current
	ring.serverID = serverID(current.Key.Public)
	if err := ring.persistLocked(); err != nil {
		return nil, err
	}
	return ring, nil
}

func (r *serverKeyRing) persistLocked() error {
	if r.path == "" {
		return nil
	}
	f := serverKeyFile{ServerID: r.serverID}
	if r.current.Epoch != 0 {
		cur := encodeServerKeySlot(r.current)
		f.Current = cur
	}
	if r.previous != nil {
		f.Previous = encodeServerKeySlot(*r.previous)
	}
	if r.pending != nil {
		f.Pending = encodeServerKeySlot(*r.pending)
	}
	if len(r.retired) > 0 {
		f.Retired = append([]serverKeyRetiredFile(nil), r.retired...)
	}
	raw, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	out := raw
	if r.env != nil {
		sealed, sealErr := r.env.Seal(raw)
		clear(raw)
		if sealErr != nil {
			return fmt.Errorf("server: seal server key: %w", sealErr)
		}
		out = sealed
	}
	dir := filepath.Dir(r.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".server-key-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(out); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, r.path); err != nil {
		return err
	}
	if r.env == nil {
		clear(raw)
	}
	return nil
}

func (r *serverKeyRing) ServerID() string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.serverID
}

// Current returns copies of the current epoch, Noise key and rotation
// signature (empty for the initial epoch 1 key).
func (r *serverKeyRing) Current() (uint32, noise.DHKey, []byte) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.current.Epoch, cloneKey(r.current.Key), append([]byte(nil), r.current.Signature...)
}

// HandshakeSlots lists the static keys accepted for new Noise_IK handshakes:
// current first, then the previous epoch while it is still within grace. A
// prepared pending key is never accepted before cold-root activation.
func (r *serverKeyRing) HandshakeSlots() []gateway.StaticKeySlot {
	r.mu.RLock()
	defer r.mu.RUnlock()
	slots := make([]gateway.StaticKeySlot, 0, 2)
	slots = append(slots, gateway.StaticKeySlot{Epoch: r.current.Epoch, Key: cloneKey(r.current.Key)})
	if r.previous != nil {
		slots = append(slots, gateway.StaticKeySlot{Epoch: r.previous.Epoch, Key: cloneKey(r.previous.Key)})
	}
	return slots
}

// ServerKeyAnnouncement returns the signed current epoch key while it differs
// from the initial unrotated key; the gateway pushes it to transports still
// bound to an older server key epoch.
func (r *serverKeyRing) ServerKeyAnnouncement() *gateway.ServerKeyAnnouncement {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if len(r.current.Signature) == 0 || r.current.Epoch <= 1 {
		return nil
	}
	return &gateway.ServerKeyAnnouncement{
		Epoch:     r.current.Epoch,
		PublicKey: append([]byte(nil), r.current.Key.Public...),
		Signature: append([]byte(nil), r.current.Signature...),
	}
}

func (r *serverKeyRing) Status() serverKeyRingStatus {
	r.mu.RLock()
	defer r.mu.RUnlock()
	st := serverKeyRingStatus{
		CurrentEpoch:       r.current.Epoch,
		CurrentPublic:      append([]byte(nil), r.current.Key.Public...),
		CurrentAnnouncedAt: r.current.AnnouncedAt,
	}
	if r.previous != nil {
		st.PreviousEpoch = r.previous.Epoch
		st.PreviousPublic = append([]byte(nil), r.previous.Key.Public...)
		st.PreviousAnnouncedAt = r.previous.AnnouncedAt
		st.PreviousRetireAfter = r.previous.RetireAfter
	}
	if r.pending != nil {
		st.PendingEpoch = r.pending.Epoch
		st.PendingPublic = append([]byte(nil), r.pending.Key.Public...)
	}
	return st
}

// Prepare creates (or returns) the pending next-epoch keypair. The pending
// key is persisted but not accepted for handshakes until Activate verifies a
// cold-root signature over it.
func (r *serverKeyRing) Prepare() (pendingEpoch uint32, pendingPublic []byte, currentEpoch uint32, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.pending != nil {
		return r.pending.Epoch, append([]byte(nil), r.pending.Key.Public...), r.current.Epoch, nil
	}
	if r.previous != nil {
		return 0, nil, r.current.Epoch, errServerKeyPreviousActive
	}
	key, err := noisechan.GenerateStatic()
	if err != nil {
		return 0, nil, r.current.Epoch, err
	}
	slot := &serverKeySlot{Epoch: r.current.Epoch + 1, Key: key}
	r.pending = slot
	if err := r.persistLocked(); err != nil {
		r.pending = nil
		return 0, nil, r.current.Epoch, err
	}
	return slot.Epoch, append([]byte(nil), slot.Key.Public...), r.current.Epoch, nil
}

// Activate verifies the cold-root signature over the pending key and makes it
// current, keeping the old current key as the previous slot until retired.
func (r *serverKeyRing) Activate(epoch uint32, publicKey, signature []byte, coldRoot ed25519.PublicKey, grace time.Duration) (previousEpoch uint32, retireAfter time.Time, err error) {
	if len(coldRoot) != ed25519.PublicKeySize {
		return 0, time.Time{}, errServerKeyColdRootMissing
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.previous != nil {
		return 0, time.Time{}, errServerKeyPreviousActive
	}
	if r.pending == nil {
		return 0, time.Time{}, errServerKeyNoPending
	}
	if r.pending.Epoch != epoch || string(r.pending.Key.Public) != string(publicKey) {
		return 0, time.Time{}, errServerKeyPendingMismatch
	}
	if !serverkey.VerifyRotation(coldRoot, epoch, publicKey, signature) {
		return 0, time.Time{}, errServerKeyBadSignature
	}
	if grace < 0 {
		grace = 0
	}
	now := r.now()
	retireAfter = now.Add(grace)
	oldCurrent := r.current
	oldPending := r.pending
	oldPrevious := r.previous
	oldRetired := r.retired

	previous := oldCurrent
	previous.RetireAfter = retireAfter
	previous.Signature = append([]byte(nil), oldCurrent.Signature...)
	next := *oldPending
	next.Signature = append([]byte(nil), signature...)
	next.AnnouncedAt = now
	next.RetireAfter = time.Time{}

	r.previous = &previous
	r.current = next
	r.pending = nil
	if err := r.persistLocked(); err != nil {
		r.current = oldCurrent
		r.pending = oldPending
		r.previous = oldPrevious
		r.retired = oldRetired
		return 0, time.Time{}, err
	}
	return previous.Epoch, retireAfter, nil
}

// Retire drops the previous key slot (and zeroes its private material) after
// the grace period and once no active session still uses it, unless force is
// set. The retired public metadata is retained for audit/status history.
func (r *serverKeyRing) Retire(epoch uint32, force bool, activeOnEpoch int, now time.Time) (currentEpoch uint32, retiredPublic []byte, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.previous == nil {
		return r.current.Epoch, nil, errServerKeyNoPrevious
	}
	if r.previous.Epoch != epoch {
		return r.current.Epoch, nil, errServerKeyWrongPrevious
	}
	if !force {
		if !r.previous.RetireAfter.IsZero() && now.Before(r.previous.RetireAfter) {
			return r.current.Epoch, nil, fmt.Errorf("%w until %s", errServerKeyGraceNotElapsed, r.previous.RetireAfter.Format(time.RFC3339))
		}
		if activeOnEpoch > 0 {
			return r.current.Epoch, nil, fmt.Errorf("%w: %d active session(s)", errServerKeySessionsActive, activeOnEpoch)
		}
	}
	oldPrevious := r.previous
	oldRetired := r.retired
	retiredPublic = append([]byte(nil), oldPrevious.Key.Public...)
	r.retired = append(r.retired, serverKeyRetiredFile{
		Epoch:     oldPrevious.Epoch,
		PublicKey: base64.StdEncoding.EncodeToString(oldPrevious.Key.Public),
		RetiredAt: now.UnixMilli(),
	})
	if len(r.retired) > 32 {
		r.retired = r.retired[len(r.retired)-32:]
	}
	r.previous = nil
	if err := r.persistLocked(); err != nil {
		r.previous = oldPrevious
		r.retired = oldRetired
		return r.current.Epoch, nil, err
	}
	// Best-effort wipe of the retired private key still referenced by the
	// local copy; gateway handshakes use cloned keys.
	for i := range oldPrevious.Key.Private {
		oldPrevious.Key.Private[i] = 0
	}
	return r.current.Epoch, retiredPublic, nil
}

func loadOrCreateOperatorToken(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err == nil {
		token := string(data)
		if len(token) >= 16 {
			return token, nil
		}
		return "", errors.New("server: operator token file is too short")
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("server: read operator token: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", err
	}
	token := randomToken(24)
	if err := os.WriteFile(path, []byte(token), 0o600); err != nil {
		return "", fmt.Errorf("server: write operator token: %w", err)
	}
	return token, nil
}

func loadOperatorTokenSealed(path string, env *envelope.Envelope) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	plain, err := env.Open(data)
	if err != nil {
		return "", fmt.Errorf("server: open sealed operator token: %w", err)
	}
	defer clear(plain)
	token := string(plain)
	if len(token) < 16 {
		return "", errors.New("server: sealed operator token is too short")
	}
	return token, nil
}

// saveOperatorTokenSealed writes the operator bootstrap token sealed under the
// key envelope so an envelope-encrypted data directory can restart without
// requiring --operator-token on every launch.
func saveOperatorTokenSealed(path string, env *envelope.Envelope, token string) error {
	if env == nil {
		return errors.New("server: envelope is required to save sealed operator token")
	}
	token = strings.TrimSpace(token)
	if len(token) < 16 {
		return errors.New("server: operator token must be at least 16 characters")
	}
	sealed, err := env.Seal([]byte(token))
	if err != nil {
		return fmt.Errorf("server: seal operator token: %w", err)
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".operator-token-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(sealed); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}
