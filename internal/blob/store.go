// Package blob implements the local content-addressed blob store. Large
// evidence never enters SQLite; only its SHA-256 id and metadata do.
//
// In encrypted mode each blob is sealed with a per-blob key derived from the
// blob DEK with HKDF-SHA256 and XChaCha20-Poly1305. The artifact id remains
// SHA-256 of the plaintext, so content addressing is unchanged.
package blob

import (
	"bytes"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/crypto/chacha20poly1305"
)

var encryptedMagic = []byte("CSBLOB01")

// Store is a root directory of sha256-named files.
type Store struct {
	root      string
	key       []byte
	encrypted bool
	closed    bool
}

// New opens an unencrypted (legacy/lab) blob store.
func New(root string) (*Store, error) {
	return newStore(root, nil)
}

// NewWithKey opens a store encrypted under a 32-byte blob DEK.
func NewWithKey(root string, key []byte) (*Store, error) {
	if len(key) != chacha20poly1305.KeySize {
		return nil, fmt.Errorf("blob: key must be %d bytes", chacha20poly1305.KeySize)
	}
	return newStore(root, append([]byte(nil), key...))
}

func newStore(root string, key []byte) (*Store, error) {
	if root == "" {
		return nil, errors.New("blob: empty root")
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, fmt.Errorf("blob: create root: %w", err)
	}
	return &Store{root: root, key: key, encrypted: key != nil}, nil
}

// Close wipes the encryption key and makes the store unusable.
func (s *Store) Close() error {
	if s == nil {
		return nil
	}
	clear(s.key)
	s.closed = true
	return nil
}

func (s *Store) perBlobKey(artifactID string) ([]byte, error) {
	return hkdf.Key(sha256.New, s.key, []byte(artifactID), "cyberstrike blob v1", chacha20poly1305.KeySize)
}

func (s *Store) seal(artifactID string, plaintext []byte) ([]byte, error) {
	key, err := s.perBlobKey(artifactID)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, chacha20poly1305.NonceSizeX)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(encryptedMagic)+len(nonce)+len(plaintext)+aead.Overhead())
	out = append(out, encryptedMagic...)
	out = append(out, nonce...)
	return aead.Seal(out, nonce, plaintext, []byte(artifactID)), nil
}

func (s *Store) open(artifactID string, data []byte) ([]byte, error) {
	if len(data) < len(encryptedMagic)+chacha20poly1305.NonceSizeX+16 ||
		!bytes.Equal(data[:len(encryptedMagic)], encryptedMagic) {
		return nil, errors.New("blob: file is not an encrypted CyberStrike blob")
	}
	key, err := s.perBlobKey(artifactID)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	nonce := data[len(encryptedMagic) : len(encryptedMagic)+chacha20poly1305.NonceSizeX]
	ct := data[len(encryptedMagic)+chacha20poly1305.NonceSizeX:]
	pt, err := aead.Open(nil, nonce, ct, []byte(artifactID))
	if err != nil {
		return nil, errors.New("blob: decryption failed (wrong key or corrupt blob)")
	}
	return pt, nil
}

// Put writes data and returns its sha256 id. Identical content is a no-op.
func (s *Store) Put(data []byte) (string, int64, error) {
	if s == nil || s.closed {
		return "", 0, errors.New("blob: store is closed")
	}
	sum := sha256.Sum256(data)
	artifactID := hex.EncodeToString(sum[:])
	path, err := s.Path(artifactID)
	if err != nil {
		return "", 0, err
	}
	if _, statErr := os.Stat(path); statErr == nil {
		return artifactID, int64(len(data)), nil
	} else if !os.IsNotExist(statErr) {
		return "", 0, fmt.Errorf("blob: stat %s: %w", artifactID, statErr)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", 0, fmt.Errorf("blob: mkdir: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".incoming-*")
	if err != nil {
		return "", 0, fmt.Errorf("blob: create temp: %w", err)
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	payload := data
	if s.encrypted {
		payload, err = s.seal(artifactID, data)
		if err != nil {
			_ = tmp.Close()
			return "", 0, fmt.Errorf("blob: encrypt: %w", err)
		}
	}
	if _, err := tmp.Write(payload); err != nil {
		_ = tmp.Close()
		return "", 0, fmt.Errorf("blob: write: %w", err)
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return "", 0, fmt.Errorf("blob: chmod: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return "", 0, fmt.Errorf("blob: close: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return "", 0, fmt.Errorf("blob: rename: %w", err)
	}
	return artifactID, int64(len(data)), nil
}

// Get reads and, in encrypted mode, decrypts a blob.
func (s *Store) Get(artifactID string) ([]byte, error) {
	if s == nil || s.closed {
		return nil, errors.New("blob: store is closed")
	}
	path, err := s.Path(artifactID)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("blob: read %s: %w", artifactID, err)
	}
	if s.encrypted {
		return s.open(artifactID, data)
	}
	if bytes.HasPrefix(data, encryptedMagic) {
		return nil, errors.New("blob: blob is encrypted; open the store with a key")
	}
	return data, nil
}

// Path validates the id and returns its on-disk path.
func (s *Store) Path(artifactID string) (string, error) {
	if len(artifactID) != 64 {
		return "", fmt.Errorf("blob: invalid artifact id length %d", len(artifactID))
	}
	for _, c := range artifactID {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return "", fmt.Errorf("blob: invalid artifact id %q", artifactID)
		}
	}
	return filepath.Join(s.root, artifactID[:2], artifactID), nil
}
