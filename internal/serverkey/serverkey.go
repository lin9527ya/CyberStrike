// Package serverkey defines the canonical, domain-separated message signed by
// the offline cold-root Ed25519 key when rotating the Teamserver's static
// Noise_IK public key, plus signature verification shared by Teamserver and
// the implant. Keeping the encoding in one place guarantees that the operator
// CLI (offline signer) and verifiers agree byte-for-byte.
package serverkey

import (
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
)

// Domain separates this signed payload from capability manifests, shred
// assertions and future cold-root signed orders.
const Domain = "cyberstrike.server-key-rotation.v1"

// RotationMessage returns the canonical bytes signed for a server static key
// rotation to epoch with the 32-byte X25519 public key:
//
//	cyberstrike.server-key-rotation.v1
//	epoch=<decimal epoch>
//	public_key=<standard base64 of the 32-byte public key>
//
// A trailing newline is included. The public key must be exactly 32 bytes;
// an invalid input still produces a deterministic message so callers can
// reject it before signing/verification.
func RotationMessage(epoch uint32, publicKey []byte) []byte {
	return []byte(fmt.Sprintf("%s\nepoch=%d\npublic_key=%s\n",
		Domain, epoch, base64.StdEncoding.EncodeToString(publicKey)))
}

// VerifyRotation reports whether signature is a valid Ed25519 signature by
// coldRoot over RotationMessage(epoch, publicKey). It rejects malformed key,
// epoch, public key and signature lengths.
func VerifyRotation(coldRoot ed25519.PublicKey, epoch uint32, publicKey, signature []byte) bool {
	if len(coldRoot) != ed25519.PublicKeySize || epoch == 0 {
		return false
	}
	if len(publicKey) != 32 || len(signature) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(coldRoot, RotationMessage(epoch, publicKey), signature)
}
