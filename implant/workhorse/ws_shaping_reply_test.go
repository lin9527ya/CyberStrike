package main

import (
	"net/http"
	"testing"
)

func TestDecodeShapedWSGatewayReplyFramedAndBare(t *testing.T) {
	// Direct gateway reply: 0x00 + payload.
	out, status, errMsg, err := decodeShapedWSGatewayReply(append([]byte{0}, []byte("handshake")...))
	if err != nil || status != http.StatusOK || errMsg != "" || string(out) != "handshake" {
		t.Fatalf("framed reply = (%q, %d, %q, %v)", out, status, errMsg, err)
	}
	// Edge error reply: 0x01 + uint16 status + message.
	body := []byte{1, 0x01, 0x93, 'f', 'o', 'r', 'b', 'i', 'd'}
	out, status, errMsg, err = decodeShapedWSGatewayReply(body)
	if err != nil || status != 403 || string(out) != "" || errMsg != "forbid" {
		t.Fatalf("error reply = (%q, %d, %q, %v)", out, status, errMsg, err)
	}
	// Edge backhaul success reply: bare protobuf payload (no 0x00 prefix).
	bare := []byte{0x0a, 0x03, 'n', 'o', 'i'}
	out, status, errMsg, err = decodeShapedWSGatewayReply(bare)
	if err != nil || status != http.StatusOK || errMsg != "" || string(out) != string(bare) {
		t.Fatalf("bare reply = (%q, %d, %q, %v)", out, status, errMsg, err)
	}
}
