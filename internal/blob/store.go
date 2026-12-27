// Package blob implements the local content-addressed blob store. Large
// evidence never enters SQLite; only its SHA-256 id and metadata do.
package blob

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// Store is a root directory of sha256-named files.
type Store struct {
	root string
}

func New(root string) (*Store, error) {
	if root == "" {
		return nil, errors.New("blob: empty root")
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, fmt.Errorf("blob: create root: %w", err)
	}
	return &Store{root: root}, nil
}

// Put writes data and returns its sha256 id. Identical content is a no-op.
func (s *Store) Put(data []byte) (string, int64, error) {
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
	if _, err := tmp.Write(data); err != nil {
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

func (s *Store) Get(artifactID string) ([]byte, error) {
	path, err := s.Path(artifactID)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("blob: read %s: %w", artifactID, err)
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
