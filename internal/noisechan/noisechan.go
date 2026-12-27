// Package noisechan centralizes the Noise_IK configuration shared by the
// teamserver gateway and the implant client.
package noisechan

import (
	"crypto/rand"
	"errors"
	"fmt"

	"github.com/flynn/noise"
)

// Prologue binds every CyberStrike handshake to this protocol version.
var Prologue = []byte("cyberstrike/v1")

// CipherSuite is Noise's X25519 + ChaCha20-Poly1305 + BLAKE2s suite.
func CipherSuite() noise.CipherSuite {
	return noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashBLAKE2s)
}

// GenerateStatic creates a fresh X25519 static keypair.
func GenerateStatic() (noise.DHKey, error) {
	key, err := CipherSuite().GenerateKeypair(rand.Reader)
	if err != nil {
		return noise.DHKey{}, fmt.Errorf("noisechan: generate keypair: %w", err)
	}
	return key, nil
}

// NewInitiator builds the implant side of a Noise_IK handshake.
func NewInitiator(local noise.DHKey, peerStatic []byte) (*noise.HandshakeState, error) {
	return newState(true, local, peerStatic)
}

// NewResponder builds the teamserver side of a Noise_IK handshake. In IK the
// responder learns the initiator's static key from message 1, so no peer
// static key is configured here; callers read it with PeerStatic().
func NewResponder(local noise.DHKey) (*noise.HandshakeState, error) {
	return newState(false, local, nil)
}

func newState(initiator bool, local noise.DHKey, peerStatic []byte) (*noise.HandshakeState, error) {
	hs, err := noise.NewHandshakeState(noise.Config{
		CipherSuite:   CipherSuite(),
		Pattern:       noise.HandshakeIK,
		Initiator:     initiator,
		Prologue:      Prologue,
		StaticKeypair: local,
		PeerStatic:    peerStatic,
		Random:        rand.Reader,
	})
	if err != nil {
		return nil, fmt.Errorf("noisechan: new handshake state: %w", err)
	}
	return hs, nil
}

// Seal encrypts plaintext under the explicitly numbered transport nonce.
// Explicit nonces let poll-based HTTP tolerate lost responses without
// desynchronising transport state.
func Seal(cs *noise.CipherState, sequence uint64, plaintext []byte) ([]byte, error) {
	if cs == nil {
		return nil, errors.New("noisechan: nil cipher state")
	}
	cs.SetNonce(sequence)
	ct, err := cs.Encrypt(nil, nil, plaintext)
	if err != nil {
		return nil, fmt.Errorf("noisechan: seal: %w", err)
	}
	return ct, nil
}

// Open decrypts ciphertext under the explicitly numbered transport nonce.
func Open(cs *noise.CipherState, sequence uint64, ciphertext []byte) ([]byte, error) {
	if cs == nil {
		return nil, errors.New("noisechan: nil cipher state")
	}
	cs.SetNonce(sequence)
	pt, err := cs.Decrypt(nil, nil, ciphertext)
	if err != nil {
		return nil, fmt.Errorf("noisechan: open: %w", err)
	}
	return pt, nil
}
