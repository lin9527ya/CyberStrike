package serverkey

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
)

func TestRotationMessageCanonical(t *testing.T) {
	pub := make([]byte, 32)
	pub[0] = 0x01
	msg := string(RotationMessage(7, pub))
	if !strings.HasPrefix(msg, Domain+"\n") {
		t.Fatalf("message missing domain: %q", msg)
	}
	if !strings.Contains(msg, "\nepoch=7\npublic_key=AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n") {
		t.Fatalf("unexpected canonical message: %q", msg)
	}
	if string(RotationMessage(7, pub)) != msg {
		t.Fatal("rotation message is not deterministic")
	}
}

func TestVerifyRotationSignRoundTrip(t *testing.T) {
	pubKey, privKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serverPub := make([]byte, 32)
	serverPub[31] = 0xAB
	sig := ed25519.Sign(privKey, RotationMessage(2, serverPub))
	if !VerifyRotation(pubKey, 2, serverPub, sig) {
		t.Fatal("valid rotation signature rejected")
	}
	if VerifyRotation(pubKey, 3, serverPub, sig) {
		t.Fatal("signature accepted for a different epoch")
	}
	tampered := append([]byte(nil), serverPub...)
	tampered[0] ^= 0xFF
	if VerifyRotation(pubKey, 2, tampered, sig) {
		t.Fatal("signature accepted for a different public key")
	}
	badSig := append([]byte(nil), sig...)
	badSig[0] ^= 0xFF
	if VerifyRotation(pubKey, 2, serverPub, badSig) {
		t.Fatal("tampered signature accepted")
	}
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	if VerifyRotation(otherPub, 2, serverPub, sig) {
		t.Fatal("signature accepted under a different cold-root key")
	}
	for name, call := range map[string]func() bool{
		"short cold root": func() bool { return VerifyRotation(pubKey[:10], 2, serverPub, sig) },
		"zero epoch":      func() bool { return VerifyRotation(pubKey, 0, serverPub, sig) },
		"short public":    func() bool { return VerifyRotation(pubKey, 2, serverPub[:16], sig) },
		"short signature": func() bool { return VerifyRotation(pubKey, 2, serverPub, sig[:10]) },
	} {
		if call() {
			t.Fatalf("%s accepted", name)
		}
	}
}
