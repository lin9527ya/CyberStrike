package capability

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
)

// Manifest signatures cover the exact manifest YAML bytes that are
// transported in PublishCapabilityRequest.manifest_yaml and stored as
// capability_manifests.manifest_blob.
func SignManifest(raw []byte, priv ed25519.PrivateKey) []byte {
	return ed25519.Sign(priv, raw)
}

func VerifyManifestSignature(pub ed25519.PublicKey, raw, sig []byte) bool {
	if len(pub) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(pub, raw, sig)
}

// ReadManifestSignatureFile accepts either a raw 64-byte signature or its
// 128-character hex encoding (with optional surrounding whitespace).
func ReadManifestSignatureFile(path string) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(raw) == ed25519.SignatureSize {
		return raw, nil
	}
	trimmed := strings.TrimSpace(string(raw))
	if len(trimmed) == ed25519.SignatureSize*2 {
		decoded, decErr := hex.DecodeString(trimmed)
		if decErr == nil && len(decoded) == ed25519.SignatureSize {
			return decoded, nil
		}
	}
	return nil, fmt.Errorf("capability: signature file %s must be 64 raw bytes or 128 hex chars", path)
}

// WriteManifestSignatureFile writes a raw 64-byte Ed25519 signature.
func WriteManifestSignatureFile(path string, sig []byte) error {
	if len(sig) != ed25519.SignatureSize {
		return errors.New("capability: invalid Ed25519 signature length")
	}
	return os.WriteFile(path, sig, 0o644)
}
