package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"testing"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/noisechan"
	"github.com/cyberstrike/cyberstrike/internal/provision"
	"github.com/cyberstrike/cyberstrike/internal/serverkey"
)

func newServerKeyTestClient(t *testing.T, withColdRoot bool) (*implantClient, ed25519.PrivateKey, ed25519.PublicKey) {
	t.Helper()
	rootPub, rootPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	staticKey, err := noisechan.GenerateStatic()
	if err != nil {
		t.Fatal(err)
	}
	oldServerKey, err := noisechan.GenerateStatic()
	if err != nil {
		t.Fatal(err)
	}
	cfg := provision.ImplantConfig{
		ListenerID: "listener-1", ServerURL: "http://127.0.0.1:8080",
		ImplantUUID: "implant-1", KeyID: "key-1",
		PrivateKey:      base64.StdEncoding.EncodeToString(staticKey.Private),
		ServerPublicKey: base64.StdEncoding.EncodeToString(oldServerKey.Public),
		SleepSec:        1, JitterPct: 10,
	}
	if withColdRoot {
		cfg.ColdRootPublicKey = base64.StdEncoding.EncodeToString(rootPub)
	}
	client, err := newImplantClient(cfg)
	if err != nil {
		t.Fatalf("newImplantClient: %v", err)
	}
	return client, rootPriv, rootPub
}

func signedUpdate(priv ed25519.PrivateKey, epoch uint32, newKey []byte) *pb.ServerKeyUpdate {
	return &pb.ServerKeyUpdate{
		Epoch: epoch, PublicKey: newKey,
		Signature: ed25519.Sign(priv, serverkey.RotationMessage(epoch, newKey)),
	}
}

func TestApplyServerKeyUpdateAdoptsVerifiedKey(t *testing.T) {
	client, rootPriv, _ := newServerKeyTestClient(t, true)
	newKey, err := noisechan.GenerateStatic()
	if err != nil {
		t.Fatal(err)
	}
	oldPeer := append([]byte(nil), client.peerStatic...)
	client.epoch = 3

	applied, err := client.applyServerKeyUpdate(signedUpdate(rootPriv, 2, newKey.Public))
	if err != nil || !applied {
		t.Fatalf("apply verified update = (%v, %v), want (true, nil)", applied, err)
	}
	if string(client.peerStatic) != string(newKey.Public) || client.serverKeyEpoch != 2 {
		t.Fatalf("adopted peer=%x epoch=%d", client.peerStatic, client.serverKeyEpoch)
	}
	if client.rekeyTo != 4 {
		t.Fatalf("rekeyTo = %d, want epoch+1 = 4", client.rekeyTo)
	}
	if string(oldPeer) == string(client.peerStatic) {
		t.Fatal("peer static key was not replaced")
	}
	// Duplicate and older epochs are idempotent no-ops.
	if applied, err := client.applyServerKeyUpdate(signedUpdate(rootPriv, 2, newKey.Public)); err != nil || applied {
		t.Fatalf("duplicate update = (%v, %v), want (false, nil)", applied, err)
	}
	if applied, err := client.applyServerKeyUpdate(signedUpdate(rootPriv, 1, newKey.Public)); err != nil || applied {
		t.Fatalf("older epoch update = (%v, %v), want (false, nil)", applied, err)
	}
	// While no transport exists a key update only swaps the peer key.
	client.epoch, client.rekeyTo = 0, 0
	nextKey, _ := noisechan.GenerateStatic()
	if applied, err := client.applyServerKeyUpdate(signedUpdate(rootPriv, 3, nextKey.Public)); err != nil || !applied {
		t.Fatalf("apply without transport = (%v, %v)", applied, err)
	}
	if client.rekeyTo != 0 || client.serverKeyEpoch != 3 {
		t.Fatalf("no-transport adoption rekeyTo=%d epoch=%d", client.rekeyTo, client.serverKeyEpoch)
	}
}

func TestApplyServerKeyUpdateRejectsBadOrUnsigned(t *testing.T) {
	client, rootPriv, _ := newServerKeyTestClient(t, true)
	newKey, _ := noisechan.GenerateStatic()
	originalPeer := append([]byte(nil), client.peerStatic...)
	client.epoch = 2
	client.rekeyTo = 0

	bad := signedUpdate(rootPriv, 2, newKey.Public)
	bad.Signature[0] ^= 0xFF
	if applied, err := client.applyServerKeyUpdate(bad); err == nil || applied {
		t.Fatalf("tampered signature accepted: applied=%v err=%v", applied, err)
	}
	if string(client.peerStatic) != string(originalPeer) || client.serverKeyEpoch != 1 || client.rekeyTo != 0 {
		t.Fatalf("client mutated by rejected update: epoch=%d rekeyTo=%d", client.serverKeyEpoch, client.rekeyTo)
	}
	// Same rejected epoch is not reported again (avoids per-poll log spam).
	if applied, err := client.applyServerKeyUpdate(bad); err != nil || applied {
		t.Fatalf("duplicate rejected update = (%v, %v), want (false, nil)", applied, err)
	}
	// A different epoch is evaluated afresh: signed for another epoch fails too.
	wrongEpoch := signedUpdate(rootPriv, 2, newKey.Public)
	if applied, err := client.applyServerKeyUpdate(&pb.ServerKeyUpdate{
		Epoch: 3, PublicKey: wrongEpoch.PublicKey, Signature: wrongEpoch.Signature,
	}); err == nil || applied {
		t.Fatalf("mismatched epoch signature accepted: applied=%v err=%v", applied, err)
	}

	// No cold-root verify key in config: updates are rejected without mutation.
	unsigned, _, _ := newServerKeyTestClient(t, false)
	otherPriv := ed25519.NewKeyFromSeed(append([]byte(nil), make([]byte, 32)...))
	if applied, err := unsigned.applyServerKeyUpdate(signedUpdate(otherPriv, 2, newKey.Public)); err == nil || applied {
		t.Fatalf("update without cold root accepted: applied=%v err=%v", applied, err)
	}
	if unsigned.serverKeyEpoch != 1 {
		t.Fatalf("unsigned client epoch = %d", unsigned.serverKeyEpoch)
	}
}
