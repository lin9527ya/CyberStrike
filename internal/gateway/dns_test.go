package gateway

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cyberstrike/cyberstrike/internal/dnstunnel"
)

var dnsTestMid atomic.Uint32

func dnsUDPExchange(t *testing.T, conn net.Conn, query []byte) []byte {
	t.Helper()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write(query); err != nil {
		t.Fatalf("dns udp write: %v", err)
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("dns udp read: %v", err)
	}
	return append([]byte(nil), buf[:n]...)
}

func dnsTCPExchange(t *testing.T, conn net.Conn, query []byte) []byte {
	t.Helper()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	var hdr [2]byte
	binary.BigEndian.PutUint16(hdr[:], uint16(len(query)))
	if _, err := conn.Write(append(hdr[:], query...)); err != nil {
		t.Fatalf("dns tcp write: %v", err)
	}
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		t.Fatalf("dns tcp read len: %v", err)
	}
	buf := make([]byte, binary.BigEndian.Uint16(hdr[:]))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("dns tcp read body: %v", err)
	}
	return buf
}

// dnsSendFrame sends a carrier action frame through the tunnel in chunks and
// reassembles the reply by fetching reply chunks when required.
func dnsSendFrame(t *testing.T, exchange func([]byte) []byte, frame []byte) []byte {
	t.Helper()
	chunks := dnstunnel.SplitChunks(frame, dnstunnel.MaxQueryChunkBytes)
	mid := uint16(dnsTestMid.Add(1))
	var final dnstunnel.Reply
	for i, chunk := range chunks {
		query, err := dnstunnel.BuildQuery(mid, uint16(i), uint16(len(chunks)), false, chunk, "t.test")
		if err != nil {
			t.Fatal(err)
		}
		resp := exchange(query)
		r, err := dnstunnel.DecodeResponse(resp)
		if err != nil {
			t.Fatalf("decode resp chunk %d: %v", i, err)
		}
		if i < len(chunks)-1 {
			if !r.Ack {
				t.Fatalf("chunk %d not acked: %+v", i, r)
			}
			continue
		}
		if r.Mid != mid {
			t.Fatalf("mid = %x", r.Mid)
		}
		final = r
	}
	if final.Total == 0 {
		t.Fatalf("final reply total=0")
	}
	out := append([]byte(nil), final.Chunk...)
	for seq := uint16(1); seq < final.Total; seq++ {
		query, err := dnstunnel.BuildQuery(mid, seq, 0, true, nil, "t.test")
		if err != nil {
			t.Fatal(err)
		}
		r, err := dnstunnel.DecodeResponse(exchange(query))
		if err != nil {
			t.Fatalf("decode fetch %d: %v", seq, err)
		}
		if r.Mid != mid || r.Total != final.Total || r.Seq != seq {
			t.Fatalf("fetch header mismatch: %+v", r)
		}
		out = append(out, r.Chunk...)
	}
	return out
}

func TestGatewayDNSCarrierUDPHandshakeAndPoll(t *testing.T) {
	g, serverStatic, clientStatic := newCarrierGateway(t)
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- g.ServeDNSUDP(ctx, pc) }()
	defer func() {
		cancel()
		_ = pc.Close()
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("ServeDNSUDP returned %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("ServeDNSUDP did not stop")
		}
	}()
	conn, err := net.Dial("udp", pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	exchange := func(q []byte) []byte { return dnsUDPExchange(t, conn, q) }
	hsFrame, initHS := carrierHandshakeFrame(t, clientStatic, serverStatic)
	reply := dnsSendFrame(t, exchange, hsFrame)
	if len(reply) == 0 || reply[0] != 0 {
		t.Fatalf("dns handshake reply prefix = %x", reply)
	}
	ack, sendCS, epoch := carrierFinishHandshake(t, initHS, reply[1:])
	pollReply := dnsSendFrame(t, exchange, carrierPollFrame(t, ack, sendCS, epoch))
	if len(pollReply) == 0 || pollReply[0] != 0 {
		t.Fatalf("dns poll reply prefix = %x", pollReply)
	}
	carrierAssertPollReply(t, pollReply[1:])

	// Malformed and non-tunnel packets are ignored (no response).
	_ = conn.SetDeadline(time.Now().Add(150 * time.Millisecond))
	_, _ = conn.Write([]byte("not dns"))
	if _, err := conn.Read(make([]byte, 64)); err == nil {
		t.Fatal("malformed UDP packet produced a response")
	}
}

func TestGatewayDNSCarrierTCPAndOutOfOrderChunks(t *testing.T) {
	g, serverStatic, clientStatic := newCarrierGateway(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- g.ServeDNSTCP(ctx, ln) }()
	defer func() {
		cancel()
		_ = ln.Close()
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("ServeDNSTCP returned %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("ServeDNSTCP did not stop")
		}
	}()
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	hsFrame, initHS := carrierHandshakeFrame(t, clientStatic, serverStatic)
	// Send the request chunks in reverse order to exercise out-of-order
	// reassembly on the server.
	chunks := dnstunnel.SplitChunks(hsFrame, dnstunnel.MaxQueryChunkBytes)
	if len(chunks) < 2 {
		t.Fatalf("handshake frame unexpectedly fits in one chunk (%d bytes)", len(hsFrame))
	}
	mid := uint16(0x7777)
	var final dnstunnel.Reply
	for i := len(chunks) - 1; i >= 0; i-- {
		query, err := dnstunnel.BuildQuery(mid, uint16(i), uint16(len(chunks)), false, chunks[i], "cs")
		if err != nil {
			t.Fatal(err)
		}
		r, err := dnstunnel.DecodeResponse(dnsTCPExchange(t, conn, query))
		if err != nil {
			t.Fatalf("decode tcp chunk %d: %v", i, err)
		}
		if i > 0 {
			if !r.Ack {
				t.Fatalf("chunk %d expected ack, got %+v", i, r)
			}
			continue
		}
		final = r
	}
	if final.Total == 0 {
		t.Fatal("final reply total=0")
	}
	reply := append([]byte(nil), final.Chunk...)
	for seq := uint16(1); seq < final.Total; seq++ {
		query, _ := dnstunnel.BuildQuery(mid, seq, 0, true, nil, "cs")
		r, err := dnstunnel.DecodeResponse(dnsTCPExchange(t, conn, query))
		if err != nil || r.Seq != seq {
			t.Fatalf("fetch %d: %+v, %v", seq, r, err)
		}
		reply = append(reply, r.Chunk...)
	}
	if len(reply) == 0 || reply[0] != 0 {
		t.Fatalf("tcp handshake reply prefix = %x", reply)
	}
	_, _, _ = carrierFinishHandshake(t, initHS, reply[1:])
}

func TestDNSTunnelReplyFetchAndRateLimit(t *testing.T) {
	state := newDNSTunnelState(DNSOptions{QueriesPerSecond: 1, Burst: 10, ReplyTTL: time.Minute})
	now := time.Unix(1_800_000_000, 0)
	state.now = func() time.Time { return now }
	// Seed a multi-chunk cached reply.
	state.replies[state.key(0x1111, "127.0.0.1")] = &dnsReply{
		chunks:  [][]byte{[]byte("aaaa"), []byte("bbbb"), []byte("cccc")},
		expires: now.Add(time.Minute),
	}
	for seq, want := range []string{"aaaa", "bbbb", "cccc"} {
		q, err := dnstunnel.BuildQuery(0x1111, uint16(seq), 0, true, nil, "cs")
		if err != nil {
			t.Fatal(err)
		}
		resp := state.handle(context.Background(), nil, q, "127.0.0.1")
		r, err := dnstunnel.DecodeResponse(resp)
		if err != nil {
			t.Fatalf("seq %d: %v", seq, err)
		}
		if r.Total != 3 || r.Seq != uint16(seq) || !bytes.Equal(r.Chunk, []byte(want)) {
			t.Fatalf("seq %d reply = %+v", seq, r)
		}
	}
	// Exhaust a small bucket, then verify refill after time advances.
	state.buckets["127.0.0.1"] = &dnsBucket{tokens: 0, last: now}
	q, _ := dnstunnel.BuildQuery(0x1111, 0, 0, true, nil, "cs")
	if resp := state.handle(context.Background(), nil, q, "127.0.0.1"); resp != nil {
		t.Fatalf("rate-limited query returned a response (%d bytes)", len(resp))
	}
	now = now.Add(2 * time.Second)
	if resp := state.handle(context.Background(), nil, q, "127.0.0.1"); resp == nil {
		t.Fatal("rate limit did not refill")
	}
	// Unknown tunnel mid is dropped.
	unknown, _ := dnstunnel.BuildQuery(0x2222, 0, 0, true, nil, "cs")
	if resp := state.handle(context.Background(), nil, unknown, "127.0.0.1"); resp != nil {
		t.Fatal("unknown fetch mid returned a response")
	}
}
