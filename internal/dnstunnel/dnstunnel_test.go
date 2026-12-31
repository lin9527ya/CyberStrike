package dnstunnel

import (
	"bytes"
	"encoding/binary"
	"errors"
	"strings"
	"testing"
)

func TestQueryRoundTripMultiLabel(t *testing.T) {
	payload := make([]byte, MaxQueryChunkBytes)
	for i := range payload {
		payload[i] = byte(i*7 + 3)
	}
	msg, err := BuildQuery(0xBEEF, 2, 5, false, payload, "t.example.com")
	if err != nil {
		t.Fatalf("BuildQuery: %v", err)
	}
	if len(msg) > 512 {
		t.Fatalf("query size %d too large for plain DNS", len(msg))
	}
	q, err := DecodeQuery(msg)
	if err != nil {
		t.Fatalf("DecodeQuery: %v", err)
	}
	if q.Mid != 0xBEEF || q.Seq != 2 || q.Total != 5 || q.Fetch {
		t.Fatalf("decoded header wrong: %+v", q)
	}
	if !bytes.Equal(q.Chunk, payload) {
		t.Fatalf("chunk mismatch")
	}
	if q.ID != binary.BigEndian.Uint16(msg[0:2]) {
		t.Fatalf("id mismatch")
	}
	// The QNAME must end with the configured suffix and use base32 labels.
	name, _, err := readName(msg, 12)
	if err != nil {
		t.Fatal(err)
	}
	labels := strings.Split(name, ".")
	if !strings.HasSuffix(name, ".t.example.com") {
		t.Fatalf("qname %q missing suffix", name)
	}
	if !strings.HasPrefix(labels[0], "csd") || len(labels[0]) != 16 {
		t.Fatalf("header label %q invalid", labels[0])
	}
}

func TestFetchQueryAndValidation(t *testing.T) {
	msg, err := BuildQuery(1, 3, 0, true, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	q, err := DecodeQuery(msg)
	if err != nil {
		t.Fatal(err)
	}
	if !q.Fetch || q.Mid != 1 || q.Seq != 3 || q.Total != 0 {
		t.Fatalf("fetch query decoded wrong: %+v", q)
	}
	if _, err := BuildQuery(1, 0, 0, false, []byte("x"), "cs"); err == nil {
		t.Fatal("data query with total=0 accepted")
	}
	if _, err := BuildQuery(1, 1, 1, false, []byte("x"), "cs"); err == nil {
		t.Fatal("data query with seq>=total accepted")
	}
	if _, err := BuildQuery(1, 0, 1, false, make([]byte, MaxQueryChunkBytes+1), "cs"); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("oversized chunk error = %v", err)
	}
	if _, err := NormalizeSuffix("bad domain!"); err == nil {
		t.Fatal("invalid suffix accepted")
	}
	if s, _ := NormalizeSuffix("t.example.com."); s != "t.example.com" {
		t.Fatalf("normalized suffix = %q", s)
	}
	// Non-TXT and non-tunnel queries are rejected with ErrNotTunnelQuery.
	bad := append([]byte(nil), msg...)
	binary.BigEndian.PutUint16(bad[len(bad)-4:len(bad)-2], 1) // QTYPE A
	if _, err := DecodeQuery(bad); !errors.Is(err, ErrNotTunnelQuery) {
		t.Fatalf("A query error = %v", err)
	}
	if _, err := DecodeQuery([]byte{1, 2, 3}); err == nil {
		t.Fatal("short query accepted")
	}
}

func TestResponseChunkAndAck(t *testing.T) {
	q, err := BuildQuery(0x1234, 0, 1, false, []byte("hello"), "cs")
	if err != nil {
		t.Fatal(err)
	}
	chunk := bytes.Repeat([]byte{0xAB}, MaxReplyChunkBytes)
	resp, err := EncodeResponse(q, 0x1234, 3, 1, 0, chunk, 0)
	if err != nil {
		t.Fatal(err)
	}
	r, err := DecodeResponse(resp)
	if err != nil {
		t.Fatalf("DecodeResponse: %v", err)
	}
	if r.Mid != 0x1234 || r.Total != 3 || r.Seq != 1 || r.Status != 0 || r.Ack || r.Truncated {
		t.Fatalf("reply header wrong: %+v", r)
	}
	if !bytes.Equal(r.Chunk, chunk) {
		t.Fatal("reply chunk mismatch")
	}
	if r.ID != binary.BigEndian.Uint16(q[0:2]) {
		t.Fatal("transaction id mismatch")
	}
	ack, err := EncodeResponse(q, 0x1234, 0, 0, 0, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	ar, err := DecodeResponse(ack)
	if err != nil {
		t.Fatalf("DecodeResponse ack: %v", err)
	}
	if !ar.Ack || ar.Mid != 0 {
		t.Fatalf("ack decode wrong: %+v", ar)
	}
	// Truncated flag surfaces for TCP retry.
	tc := append([]byte(nil), resp...)
	tc[2] |= 0x02
	tr, err := DecodeResponse(tc)
	if err != nil || !tr.Truncated {
		t.Fatalf("truncated response = %+v, %v", tr, err)
	}
	// NXDOMAIN is an error, not an ack.
	nx := append([]byte(nil), ack...)
	nx[3] = 3
	if _, err := DecodeResponse(nx); err == nil {
		t.Fatal("NXDOMAIN treated as ack")
	}
	if _, err := EncodeResponse(q, 1, 2, 2, 0, nil, 0); err == nil {
		t.Fatal("seq>=total accepted")
	}
}

func TestSplitChunks(t *testing.T) {
	chunks := SplitChunks(nil, 4)
	if len(chunks) != 1 || len(chunks[0]) != 0 {
		t.Fatalf("empty split = %v", chunks)
	}
	data := []byte("0123456789")
	chunks = SplitChunks(data, 4)
	if len(chunks) != 3 || string(chunks[0]) != "0123" || string(chunks[1]) != "4567" || string(chunks[2]) != "89" {
		t.Fatalf("split = %q", chunks)
	}
}
