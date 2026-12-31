package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cyberstrike/cyberstrike/internal/dnstunnel"
)

type fakeDNSServer struct {
	t       *testing.T
	udp     net.PacketConn
	tcp     net.Listener
	handler func(frame []byte) []byte
	forceTC bool
	mu      sync.Mutex
	pending map[string]*fakeDNSPending
	replies map[string][][]byte
	udpQ    atomic.Int32
	tcpQ    atomic.Int32
	got     [][]byte
	closed  chan struct{}
}

type fakeDNSPending struct {
	total  uint16
	chunks map[uint16][]byte
	got    int
}

func startFakeDNSServer(t *testing.T, handler func(frame []byte) []byte) *fakeDNSServer {
	t.Helper()
	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	udpPC, err := net.ListenPacket("udp", tcpLn.Addr().String())
	if err != nil {
		tcpLn.Close()
		t.Fatal(err)
	}
	s := &fakeDNSServer{
		t: t, udp: udpPC, tcp: tcpLn, handler: handler,
		pending: map[string]*fakeDNSPending{}, replies: map[string][][]byte{}, closed: make(chan struct{}),
	}
	go s.serveUDP()
	go s.serveTCP()
	t.Cleanup(func() {
		_ = udpPC.Close()
		_ = tcpLn.Close()
	})
	return s
}

func (s *fakeDNSServer) serveUDP() {
	buf := make([]byte, 4096)
	for {
		n, addr, err := s.udp.ReadFrom(buf)
		if err != nil {
			return
		}
		s.udpQ.Add(1)
		msg := append([]byte(nil), buf[:n]...)
		resp := s.handle(msg)
		if resp == nil {
			continue
		}
		if s.forceTC {
			resp[2] |= 0x02
		}
		_, _ = s.udp.WriteTo(resp, addr)
	}
}

func (s *fakeDNSServer) serveTCP() {
	for {
		conn, err := s.tcp.Accept()
		if err != nil {
			return
		}
		go func(conn net.Conn) {
			defer conn.Close()
			for {
				var hdr [2]byte
				if _, err := io.ReadFull(conn, hdr[:]); err != nil {
					return
				}
				n := int(binary.BigEndian.Uint16(hdr[:]))
				if n < 12 || n > 4096 {
					return
				}
				msg := make([]byte, n)
				if _, err := io.ReadFull(conn, msg); err != nil {
					return
				}
				s.tcpQ.Add(1)
				resp := s.handle(msg)
				if resp == nil {
					continue
				}
				binary.BigEndian.PutUint16(hdr[:], uint16(len(resp)))
				if _, err := conn.Write(append(hdr[:], resp...)); err != nil {
					return
				}
			}
		}(conn)
	}
}

func (s *fakeDNSServer) handle(msg []byte) []byte {
	q, err := dnstunnel.DecodeQuery(msg)
	if err != nil {
		return nil
	}
	key := string(rune(q.Mid))
	s.mu.Lock()
	defer s.mu.Unlock()
	if q.Fetch {
		chunks := s.replies[key]
		if chunks == nil || int(q.Seq) >= len(chunks) {
			return nil
		}
		resp, _ := dnstunnel.EncodeResponse(msg, q.Mid, uint16(len(chunks)), q.Seq, 0, chunks[q.Seq], 0)
		return resp
	}
	if chunks := s.replies[key]; chunks != nil {
		resp, _ := dnstunnel.EncodeResponse(msg, q.Mid, 0, q.Seq, 0, nil, 0)
		return resp
	}
	p := s.pending[key]
	if p == nil {
		p = &fakeDNSPending{total: q.Total, chunks: map[uint16][]byte{}}
		s.pending[key] = p
	}
	if _, dup := p.chunks[q.Seq]; !dup {
		p.chunks[q.Seq] = append([]byte(nil), q.Chunk...)
		p.got++
	}
	if p.got < int(p.total) {
		resp, _ := dnstunnel.EncodeResponse(msg, q.Mid, 0, q.Seq, 0, nil, 0)
		return resp
	}
	frame := make([]byte, 0)
	for i := uint16(0); i < p.total; i++ {
		frame = append(frame, p.chunks[i]...)
	}
	delete(s.pending, key)
	s.got = append(s.got, frame)
	reply := s.handler(frame)
	chunks := dnstunnel.SplitChunks(reply, dnstunnel.MaxReplyChunkBytes)
	s.replies[key] = chunks
	resp, _ := dnstunnel.EncodeResponse(msg, q.Mid, uint16(len(chunks)), 0, 0, chunks[0], 0)
	return resp
}

func TestPostDNSCarrierMultiChunkRequestAndReply(t *testing.T) {
	replyPayload := bytes.Repeat([]byte("reply-chunk-"), 55) // 660 bytes -> 3 reply chunks
	srv := startFakeDNSServer(t, func(frame []byte) []byte {
		return append([]byte{0}, replyPayload...)
	})
	client := &implantClient{
		endpoints: []endpointState{{URL: "dns://" + srv.tcp.Addr().String() + "/t.example.test", Transport: "dns"}},
	}
	body := bytes.Repeat([]byte("request-body-"), 25) // 325 bytes -> 4 request chunks
	out, status, err := client.post(context.Background(), "/v1/handshake", body, nil, "")
	if err != nil || status != http.StatusOK {
		t.Fatalf("dns post status=%d err=%v", status, err)
	}
	if !bytes.Equal(out, replyPayload) {
		t.Fatalf("dns reply length=%d want=%d", len(out), len(replyPayload))
	}
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if len(srv.got) != 1 {
		t.Fatalf("server got %d frames", len(srv.got))
	}
	wantFrame := buildCarrierActionFrame(body, "")
	if !bytes.Equal(srv.got[0], wantFrame) {
		t.Fatalf("assembled request frame mismatch: len=%d want=%d", len(srv.got[0]), len(wantFrame))
	}
	if srv.udpQ.Load() == 0 || srv.tcpQ.Load() != 0 {
		t.Fatalf("expected UDP exchange only (udp=%d tcp=%d)", srv.udpQ.Load(), srv.tcpQ.Load())
	}
}

func TestPostDNSCarrierTruncatedFallsBackToTCP(t *testing.T) {
	srv := startFakeDNSServer(t, func(frame []byte) []byte {
		if frame[0] != 2 {
			t.Errorf("poll frame action = %d", frame[0])
		}
		return append([]byte{0}, []byte("tcp-fallback-reply")...)
	})
	srv.forceTC = true
	client := &implantClient{
		endpoints: []endpointState{{URL: "dns://" + srv.tcp.Addr().String() + "?suffix=t.test&tcp=0", Transport: "dns"}},
	}
	out, status, err := client.post(context.Background(), "/v1/poll", []byte("poll-body"), nil, "tid-1")
	if err != nil || status != http.StatusOK {
		t.Fatalf("dns fallback status=%d err=%v", status, err)
	}
	if string(out) != "tcp-fallback-reply" {
		t.Fatalf("fallback reply = %q", out)
	}
	if srv.udpQ.Load() == 0 || srv.tcpQ.Load() == 0 {
		t.Fatalf("expected UDP attempt then TCP retry (udp=%d tcp=%d)", srv.udpQ.Load(), srv.tcpQ.Load())
	}
}

func TestPostDNSCarrierApplicationErrorStatus(t *testing.T) {
	srv := startFakeDNSServer(t, func(frame []byte) []byte {
		reply := make([]byte, 3+len("forbidden"))
		reply[0] = 1
		binary.BigEndian.PutUint16(reply[1:3], 403)
		copy(reply[3:], "forbidden")
		return reply
	})
	client := &implantClient{
		endpoints: []endpointState{{URL: "dns://" + srv.tcp.Addr().String() + "?tcp=1", Transport: "dns"}},
	}
	out, status, err := client.post(context.Background(), "/v1/poll", []byte("x"), nil, "tid")
	if err != nil || status != http.StatusForbidden || string(out) != "forbidden" {
		t.Fatalf("app error out=%q status=%d err=%v", out, status, err)
	}
	if srv.udpQ.Load() != 0 {
		t.Fatalf("tcp=1 still used UDP (%d queries)", srv.udpQ.Load())
	}
}

func TestDNSEndpointParsingAndDriverSelection(t *testing.T) {
	cfg, err := parseDNSEndpoint("dns://192.0.2.10:5353/t.example.com")
	if err != nil || cfg.addr != "192.0.2.10:5353" || cfg.suffix != "t.example.com" || cfg.forceTCP {
		t.Fatalf("parse endpoint = %+v, %v", cfg, err)
	}
	cfg, err = parseDNSEndpoint("dns://example.com?tcp=1&suffix=a.example")
	if err != nil || cfg.addr != "example.com:53" || cfg.suffix != "a.example" || !cfg.forceTCP {
		t.Fatalf("parse endpoint defaults = %+v, %v", cfg, err)
	}
	if _, err := parseDNSEndpoint("http://example.com"); err == nil {
		t.Fatal("http URL accepted as dns endpoint")
	}
	driver := selectTransportDriver(&implantClient{}, endpointState{URL: "dns://127.0.0.1:5353", Transport: "dns"})
	if driver.Name() != "dns" {
		t.Fatalf("driver = %q", driver.Name())
	}
	driver = selectTransportDriver(&implantClient{}, endpointState{URL: "dns://127.0.0.1:5353"})
	if driver.Name() != "dns" {
		t.Fatalf("url-detected driver = %q", driver.Name())
	}
	_ = time.Now
}
