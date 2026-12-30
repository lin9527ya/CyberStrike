package main

import (
	"bytes"
	"testing"

	"github.com/flynn/noise"
	"google.golang.org/protobuf/proto"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/noisechan"
	"github.com/cyberstrike/cyberstrike/internal/provision"
)

func TestProtectSensitiveBytesZerosOnRelease(t *testing.T) {
	buf := []byte("transient-key-material")
	release := protectSensitiveBytes(buf)
	release()
	for i, b := range buf {
		if b != 0 {
			t.Fatalf("protectSensitiveBytes left byte %d = %d after release", i, b)
		}
	}
	releaseEmpty := protectSensitiveBytes(nil)
	releaseEmpty()
}

func TestSleepMaskSealsAndRestoresClientAndRing(t *testing.T) {
	sendKey := bytes.Repeat([]byte{0x11}, 32)
	recvKey := bytes.Repeat([]byte{0x22}, 32)
	staticPriv := bytes.Repeat([]byte{0x31}, 32)
	staticPub := bytes.Repeat([]byte{0x32}, 32)
	peer := bytes.Repeat([]byte{0x41}, 32)
	prevPeer := bytes.Repeat([]byte{0x42}, 32)
	edgeKey := bytes.Repeat([]byte{0x51}, 32)
	coldRoot := bytes.Repeat([]byte{0x61}, 32)
	c := &implantClient{
		cfg:                provision.ImplantConfig{ListenerID: "l1"},
		static:             noise.DHKey{Private: staticPriv, Public: staticPub},
		peerStatic:         peer,
		previousPeerStatic: prevPeer,
		edgeKey:            edgeKey,
		coldRootPubKey:     coldRoot,
		send:               noise.UnsafeNewCipherState(noisechan.CipherSuite(), [32]byte(sendKey), 7),
		recv:               noise.UnsafeNewCipherState(noisechan.CipherSuite(), [32]byte(recvKey), 9),
	}
	ring := newExecutedRing(8)
	plainPayload := []byte("cached secret task output")
	ring.Put(&pb.TaskResult{TaskId: "task-ring", Payload: plainPayload, Detail: "ok"})
	cached := ring.Get("task-ring")
	if cached == nil || !bytes.Equal(cached.GetPayload(), plainPayload) {
		t.Fatal("ring setup failed")
	}

	guard, err := sealSleepState(c, ring)
	if err != nil {
		t.Fatalf("sealSleepState: %v", err)
	}
	if c.send != nil || c.recv != nil {
		t.Fatal("cipher states were not dropped while masked")
	}
	if c.static.Private != nil || c.static.Public != nil || c.peerStatic != nil || c.previousPeerStatic != nil ||
		c.edgeKey != nil || c.coldRootPubKey != nil {
		t.Fatal("key fields were not cleared while masked")
	}
	for _, buf := range [][]byte{staticPriv, staticPub, peer, prevPeer, edgeKey, coldRoot, plainPayload} {
		for _, b := range buf {
			if b != 0 {
				t.Fatal("sensitive plaintext was not zeroed while masked")
			}
		}
	}
	if bytes.Contains(cached.GetPayload(), []byte("cached secret")) {
		t.Fatal("ring payload still contains plaintext while masked")
	}
	if len(cached.GetPayload()) == 0 || len(guard.key) != 32 || len(guard.sealed) == 0 {
		t.Fatal("masked state or ring payload missing")
	}
	capturedKey := guard.key

	if err := guard.Restore(c, ring); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if c.send == nil || c.recv == nil {
		t.Fatal("cipher states were not restored")
	}
	if !bytes.Equal(c.static.Private, bytes.Repeat([]byte{0x31}, 32)) ||
		!bytes.Equal(c.static.Public, bytes.Repeat([]byte{0x32}, 32)) ||
		!bytes.Equal(c.peerStatic, bytes.Repeat([]byte{0x41}, 32)) ||
		!bytes.Equal(c.previousPeerStatic, bytes.Repeat([]byte{0x42}, 32)) ||
		!bytes.Equal(c.edgeKey, bytes.Repeat([]byte{0x51}, 32)) ||
		!bytes.Equal(c.coldRootPubKey, bytes.Repeat([]byte{0x61}, 32)) {
		t.Fatal("key fields did not round-trip through the sleep mask")
	}
	// Restored Noise cipher state must produce the same keystream as a fresh
	// state with the same key and nonce.
	c.send.SetNonce(7)
	ct, err := c.send.Encrypt(nil, nil, []byte("ping"))
	if err != nil {
		t.Fatal(err)
	}
	ref := noise.UnsafeNewCipherState(noisechan.CipherSuite(), [32]byte(sendKey), 7)
	want, err := ref.Encrypt(nil, nil, []byte("ping"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ct, want) {
		t.Fatal("restored send cipher state diverged from original key/nonce")
	}
	c.recv.SetNonce(9)
	if pt, err := c.recv.Decrypt(nil, nil, mustEncryptAt(t, recvKey, 9, []byte("pong"))); err != nil || string(pt) != "pong" {
		t.Fatalf("restored recv cipher state failed: %v %q", err, pt)
	}
	if !bytes.Equal(ring.Get("task-ring").GetPayload(), []byte("cached secret task output")) {
		t.Fatalf("ring payload not restored: %q", ring.Get("task-ring").GetPayload())
	}
	if _, ok := protoMessageOK(ring.Get("task-ring")); !ok {
		t.Fatal("restored ring result invalid")
	}
	guard.Destroy()
	for _, b := range capturedKey {
		if b != 0 {
			t.Fatal("Destroy did not zero the ephemeral sleep key")
		}
	}
	if guard.sealed != nil {
		t.Fatal("Destroy did not drop sealed state")
	}
}

func mustEncryptAt(t *testing.T, key []byte, nonce uint64, plain []byte) []byte {
	t.Helper()
	cs := noise.UnsafeNewCipherState(noisechan.CipherSuite(), [32]byte(key), nonce)
	ct, err := cs.Encrypt(nil, nil, plain)
	if err != nil {
		t.Fatal(err)
	}
	return ct
}

func protoMessageOK(m proto.Message) (struct{}, bool) {
	if m == nil {
		return struct{}{}, false
	}
	_, err := proto.Marshal(m)
	return struct{}{}, err == nil
}

func TestSleepMaskRejectsTamperedSealedState(t *testing.T) {
	c := &implantClient{static: noise.DHKey{Private: bytes.Repeat([]byte{1}, 32), Public: bytes.Repeat([]byte{2}, 32)}}
	guard, err := sealSleepState(c, nil)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	guard.sealed[len(guard.sealed)-1] ^= 0xFF
	if err := guard.Restore(c, nil); err == nil {
		t.Fatal("tampered sealed state was accepted")
	}
	guard.Destroy()
}

func TestSleepMaskRotateReencryptsStateAndRing(t *testing.T) {
	sendKey := bytes.Repeat([]byte{0x71}, 32)
	recvKey := bytes.Repeat([]byte{0x72}, 32)
	staticPriv := bytes.Repeat([]byte{0x73}, 32)
	staticPub := bytes.Repeat([]byte{0x74}, 32)
	peer := bytes.Repeat([]byte{0x75}, 32)
	prevPeer := bytes.Repeat([]byte{0x76}, 32)
	edgeKey := bytes.Repeat([]byte{0x77}, 32)
	coldRoot := bytes.Repeat([]byte{0x78}, 32)
	c := &implantClient{
		cfg:                provision.ImplantConfig{ListenerID: "l1"},
		static:             noise.DHKey{Private: staticPriv, Public: staticPub},
		peerStatic:         peer,
		previousPeerStatic: prevPeer,
		edgeKey:            edgeKey,
		coldRootPubKey:     coldRoot,
		send:               noise.UnsafeNewCipherState(noisechan.CipherSuite(), [32]byte(sendKey), 3),
		recv:               noise.UnsafeNewCipherState(noisechan.CipherSuite(), [32]byte(recvKey), 5),
	}
	ring := newExecutedRing(8)
	plainPayload := []byte("rotated cached task output")
	ring.Put(&pb.TaskResult{TaskId: "task-rotate", Payload: plainPayload})
	cached := ring.Get("task-rotate")
	if cached == nil {
		t.Fatal("ring setup failed")
	}
	guard, err := sealSleepState(c, ring)
	if err != nil {
		t.Fatalf("sealSleepState: %v", err)
	}
	oldKey := guard.key
	oldKeyCopy := append([]byte(nil), guard.key...)
	oldSealed := append([]byte(nil), guard.sealed...)
	oldRingCT := append([]byte(nil), cached.GetPayload()...)
	if bytes.Contains(cached.GetPayload(), []byte("rotated cached")) {
		t.Fatal("ring payload leaked plaintext before rotation")
	}

	if err := guard.Rotate(ring); err != nil {
		t.Fatalf("first Rotate: %v", err)
	}
	if bytes.Equal(guard.key, oldKeyCopy) || len(guard.key) != 32 {
		t.Fatal("Rotate did not install a fresh ephemeral key")
	}
	for i, b := range oldKey {
		if b != 0 {
			t.Fatalf("Rotate did not zero the previous key byte %d = %d", i, b)
		}
	}
	if bytes.Equal(guard.sealed, oldSealed) {
		t.Fatal("Rotate did not re-encrypt the sealed state blob")
	}
	if bytes.Equal(cached.GetPayload(), oldRingCT) || bytes.Contains(cached.GetPayload(), []byte("rotated cached")) {
		t.Fatal("Rotate did not re-encrypt the ring payload under the new key")
	}
	// A second rotation must chain cleanly.
	if err := guard.Rotate(ring); err != nil {
		t.Fatalf("second Rotate: %v", err)
	}
	if err := guard.Restore(c, ring); err != nil {
		t.Fatalf("Restore after rotations: %v", err)
	}
	if !bytes.Equal(c.static.Private, bytes.Repeat([]byte{0x73}, 32)) ||
		!bytes.Equal(c.peerStatic, bytes.Repeat([]byte{0x75}, 32)) ||
		!bytes.Equal(c.edgeKey, bytes.Repeat([]byte{0x77}, 32)) {
		t.Fatal("key fields did not survive key rotations")
	}
	if got := string(ring.Get("task-rotate").GetPayload()); got != "rotated cached task output" {
		t.Fatalf("ring payload after rotations = %q", got)
	}
	guard.Destroy()
	if err := (*sleepGuard)(nil).Rotate(nil); err == nil {
		t.Fatal("nil guard Rotate should fail")
	}
}
