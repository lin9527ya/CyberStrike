package dohwire

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestRoundTripSmallAndLarge(t *testing.T) {
	for _, payload := range [][]byte{{}, []byte("hello"), bytes.Repeat([]byte{0xAB}, maxChunk+17), bytes.Repeat([]byte("x"), 150000)} {
		q, err := EncodeQuery(payload)
		if err != nil {
			t.Fatalf("EncodeQuery(%d): %v", len(payload), err)
		}
		id, got, err := DecodeQuery(q)
		if err != nil {
			t.Fatalf("DecodeQuery(%d): %v", len(payload), err)
		}
		if !bytes.Equal(got, payload) {
			t.Fatalf("query roundtrip len=%d got=%d", len(payload), len(got))
		}
		resp, err := EncodeResponse(id, got)
		if err != nil {
			t.Fatalf("EncodeResponse: %v", err)
		}
		gotResp, err := DecodeResponse(resp)
		if err != nil {
			t.Fatalf("DecodeResponse: %v", err)
		}
		if !bytes.Equal(gotResp, payload) {
			t.Fatalf("response roundtrip mismatch")
		}
	}
}

func TestDecodeRejectsMalformed(t *testing.T) {
	q, err := EncodeQuery([]byte("payload"))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := DecodeQuery(nil); err == nil {
		t.Fatal("short message accepted")
	}
	if _, _, err := DecodeQuery(q[:20]); err == nil {
		t.Fatal("truncated message accepted")
	}
	badQD := append([]byte(nil), q...)
	binary.BigEndian.PutUint16(badQD[4:6], 2)
	if _, _, err := DecodeQuery(badQD); err == nil {
		t.Fatal("qdcount=2 accepted")
	}
	badRD := append([]byte(nil), q...)
	binary.BigEndian.PutUint16(badRD[len(badRD)-13:len(badRD)-11], 0xFFFF)
	if _, _, err := DecodeQuery(badRD); err == nil {
		t.Fatal("oversized rdata accepted")
	}
	tooBig := make([]byte, MaxPayload+1)
	if _, err := EncodeQuery(tooBig); err == nil {
		t.Fatal("oversized payload encoded")
	}
}
