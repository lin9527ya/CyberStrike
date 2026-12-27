package capability

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"
)

func TestManifestSignatureRoundTrip(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte("capability:\n  id: linux.signed\n  version: 1.0.0\n")
	sig := SignManifest(raw, priv)
	if !VerifyManifestSignature(pub, raw, sig) {
		t.Fatal("valid manifest signature rejected")
	}
	if VerifyManifestSignature(pub, append(raw, ' '), sig) {
		t.Fatal("tampered manifest accepted")
	}
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	if VerifyManifestSignature(otherPub, raw, sig) {
		t.Fatal("wrong public key accepted")
	}
	if VerifyManifestSignature(pub, raw, nil) {
		t.Fatal("empty signature accepted")
	}
	dir := t.TempDir()
	for name, content := range map[string][]byte{
		"raw.sig": sig,
		"hex.sig": []byte("\n" + hexString(sig) + "\n"),
	} {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := ReadManifestSignatureFile(path)
		if err != nil || string(got) != string(sig) {
			t.Fatalf("%s: got len=%d err=%v", name, len(got), err)
		}
	}
}

func hexString(b []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, len(b)*2)
	for i, v := range b {
		out[i*2] = digits[v>>4]
		out[i*2+1] = digits[v&0xf]
	}
	return string(out)
}
