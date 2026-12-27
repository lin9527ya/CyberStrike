package analyzer

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

// ParseBlobFile reads one read-only artifact from disk inside the worker
// sandbox, verifies its content hash and returns a strict Graph Diff.
func ParseBlobFile(path, artifactID, parserVersion string) (*pb.GraphDiff, error) {
	if path == "" {
		return nil, errors.New("analyzer-worker: --blob required")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("analyzer-worker: open blob: %w", err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("analyzer-worker: stat blob: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return nil, errors.New("analyzer-worker: blob must be a regular file")
	}
	if fi.Size() > MaxArtifactBytes {
		return nil, fmt.Errorf("analyzer-worker: blob size %d exceeds %d byte limit", fi.Size(), MaxArtifactBytes)
	}
	data, err := io.ReadAll(io.LimitReader(f, MaxArtifactBytes+1))
	if err != nil {
		return nil, fmt.Errorf("analyzer-worker: read blob: %w", err)
	}
	if len(data) > MaxArtifactBytes {
		return nil, fmt.Errorf("analyzer-worker: blob exceeds %d byte limit", MaxArtifactBytes)
	}
	if artifactID != "" {
		sum := sha256.Sum256(data)
		if hex.EncodeToString(sum[:]) != artifactID {
			return nil, errors.New("analyzer-worker: blob sha256 does not match artifact id")
		}
	}
	return Parse(artifactID, data, parserVersion)
}
