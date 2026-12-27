package noisechan

import (
	"bytes"
	"crypto/rand"
	"testing"

	"github.com/flynn/noise"
)

func TestIKHandshakeAndTransportNonces(t *testing.T) {
	cs := CipherSuite()
	serverKey, err := cs.GenerateKeypair(rand.Reader)
	if err != nil {
		t.Fatalf("server key: %v", err)
	}
	clientKey, err := cs.GenerateKeypair(rand.Reader)
	if err != nil {
		t.Fatalf("client key: %v", err)
	}

	initiator, err := NewInitiator(clientKey, serverKey.Public)
	if err != nil {
		t.Fatalf("initiator: %v", err)
	}
	responder, err := NewResponder(serverKey)
	if err != nil {
		t.Fatalf("responder: %v", err)
	}

	msg1, iSend0, iRecv0, err := initiator.WriteMessage(nil, []byte("checkin"))
	if err != nil {
		t.Fatalf("write msg1: %v", err)
	}
	if iSend0 != nil || iRecv0 != nil {
		t.Fatal("initiator unexpectedly completed handshake on msg1")
	}
	payload, rSend0, rRecv0, err := responder.ReadMessage(nil, msg1)
	if err != nil {
		t.Fatalf("read msg1: %v", err)
	}
	if string(payload) != "checkin" {
		t.Fatalf("responder payload = %q", payload)
	}
	if !bytes.Equal(responder.PeerStatic(), clientKey.Public) {
		t.Fatal("responder did not learn the initiator static key")
	}
	if rSend0 != nil || rRecv0 != nil {
		t.Fatal("responder unexpectedly completed handshake on msg1")
	}

	msg2, rRecv, rSend, err := responder.WriteMessage(nil, []byte("ack"))
	if err != nil {
		t.Fatalf("write msg2: %v", err)
	}
	if rRecv == nil || rSend == nil {
		t.Fatal("responder did not produce cipher states")
	}
	ack, iSend, iRecv, err := initiator.ReadMessage(nil, msg2)
	if err != nil {
		t.Fatalf("read msg2: %v", err)
	}
	if string(ack) != "ack" {
		t.Fatalf("initiator ack = %q", ack)
	}
	if iSend == nil || iRecv == nil {
		t.Fatal("initiator did not produce cipher states")
	}

	// Explicit nonces can skip values (lost responses) and still open.
	ct, err := Seal(iSend, 1, []byte("request-1"))
	if err != nil {
		t.Fatalf("seal req 1: %v", err)
	}
	pt, err := Open(rRecv, 1, ct)
	if err != nil || string(pt) != "request-1" {
		t.Fatalf("open req 1 = %q, %v", pt, err)
	}
	ct, err = Seal(iSend, 4, []byte("request-4"))
	if err != nil {
		t.Fatalf("seal req 4: %v", err)
	}
	pt, err = Open(rRecv, 4, ct)
	if err != nil || string(pt) != "request-4" {
		t.Fatalf("open req 4 = %q, %v", pt, err)
	}

	ct, err = Seal(rSend, 7, []byte("response-7"))
	if err != nil {
		t.Fatalf("seal resp 7: %v", err)
	}
	pt, err = Open(iRecv, 7, ct)
	if err != nil || string(pt) != "response-7" {
		t.Fatalf("open resp 7 = %q, %v", pt, err)
	}

	// Wrong peer static key must fail the handshake.
	wrongKey, _ := cs.GenerateKeypair(rand.Reader)
	wrongInitiator, err := NewInitiator(clientKey, wrongKey.Public)
	if err != nil {
		t.Fatalf("wrong initiator: %v", err)
	}
	badMsg, _, _, err := wrongInitiator.WriteMessage(nil, []byte("checkin"))
	if err != nil {
		t.Fatalf("wrong write: %v", err)
	}
	badResponder, err := NewResponder(serverKey)
	if err != nil {
		t.Fatalf("bad responder: %v", err)
	}
	if _, _, _, err := badResponder.ReadMessage(nil, badMsg); err == nil {
		t.Fatal("handshake with wrong server static key unexpectedly succeeded")
	}
}

func TestHandshakeUsesIKPattern(t *testing.T) {
	if noise.HandshakeIK.Name != "IK" {
		t.Fatalf("noise.HandshakeIK = %q, want IK", noise.HandshakeIK.Name)
	}
}
