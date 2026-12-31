package gateway

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/cyberstrike/cyberstrike/internal/dnstunnel"
)

// DNSOptions configures the minimal DNS TXT tunnel carrier. Zero values pick
// safe defaults: TTL 0 (answers are not cacheable), 50 queries/s per source
// IP with burst 100, 1024 pending request assemblies, 2048 cached replies and
// a 256 KiB maximum reassembled message.
type DNSOptions struct {
	TTL              uint32
	QueriesPerSecond float64
	Burst            int
	MaxPending       int
	MaxReplies       int
	MaxMessageBytes  int
	PendingTTL       time.Duration
	ReplyTTL         time.Duration
}

const (
	defaultDNSQueriesPerSecond = 50
	defaultDNSBurst            = 100
	defaultDNSMaxPending       = 1024
	defaultDNSMaxReplies       = 2048
	defaultDNSMaxMessageBytes  = 256 << 10
	defaultDNSPendingTTL       = 15 * time.Second
	defaultDNSReplyTTL         = 30 * time.Second
)

func (o DNSOptions) withDefaults() DNSOptions {
	if o.QueriesPerSecond <= 0 {
		o.QueriesPerSecond = defaultDNSQueriesPerSecond
	}
	if o.Burst <= 0 {
		o.Burst = defaultDNSBurst
	}
	if o.MaxPending <= 0 {
		o.MaxPending = defaultDNSMaxPending
	}
	if o.MaxReplies <= 0 {
		o.MaxReplies = defaultDNSMaxReplies
	}
	if o.MaxMessageBytes <= 0 {
		o.MaxMessageBytes = defaultDNSMaxMessageBytes
	}
	if o.PendingTTL <= 0 {
		o.PendingTTL = defaultDNSPendingTTL
	}
	if o.ReplyTTL <= 0 {
		o.ReplyTTL = defaultDNSReplyTTL
	}
	if o.TTL > 3600 {
		o.TTL = 3600
	}
	return o
}

// SetDNSOptions configures the DNS TXT tunnel carrier options. It is normally
// called once at startup before ServeDNSUDP/ServeDNSTCP are started.
func (g *Gateway) SetDNSOptions(opts DNSOptions) {
	g.dnsOpts = opts.withDefaults()
}

func (g *Gateway) dnsOptions() DNSOptions {
	if g.dnsOpts.QueriesPerSecond == 0 {
		return DNSOptions{}.withDefaults()
	}
	return g.dnsOpts
}

// ServeDNSUDP serves the DNS tunnel carrier over a UDP packet socket. Each
// query is a self-contained TXT request; intermediate request chunks are
// acknowledged with an empty NOERROR response and the completing chunk (or a
// fetch query) returns one reply chunk in a TXT answer.
func (g *Gateway) ServeDNSUDP(ctx context.Context, pc net.PacketConn) error {
	if pc == nil {
		return errors.New("gateway: nil dns udp socket")
	}
	state := newDNSTunnelState(g.dnsOptions())
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = pc.Close()
		case <-done:
		}
	}()
	defer close(done)
	buf := make([]byte, 4096)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			if ne, ok := err.(net.Error); ok && ne.Temporary() {
				time.Sleep(20 * time.Millisecond)
				continue
			}
			return err
		}
		packet := append([]byte(nil), buf[:n]...)
		remoteIP := hostOnly(addr.String())
		resp := state.handle(ctx, g, packet, remoteIP)
		if len(resp) == 0 {
			continue
		}
		_, _ = pc.WriteTo(resp, addr)
	}
}

// ServeDNSTCP serves the DNS tunnel carrier over DNS-over-TCP (2-byte length
// prefixed messages), used automatically by the Workhorse carrier when UDP is
// unavailable or answers are truncated.
func (g *Gateway) ServeDNSTCP(ctx context.Context, ln net.Listener) error {
	if ln == nil {
		return errors.New("gateway: nil dns tcp listener")
	}
	state := newDNSTunnelState(g.dnsOptions())
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = ln.Close()
		case <-done:
		}
	}()
	defer close(done)
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			if ne, ok := err.(net.Error); ok && ne.Temporary() {
				time.Sleep(50 * time.Millisecond)
				continue
			}
			return err
		}
		go g.serveDNSConn(ctx, state, conn)
	}
}

func (g *Gateway) serveDNSConn(ctx context.Context, state *dnsTunnelState, conn net.Conn) {
	defer conn.Close()
	remoteIP := hostOnly(conn.RemoteAddr().String())
	var hdr [2]byte
	for {
		_ = conn.SetReadDeadline(time.Now().Add(tcpCarrierIdleTimeout))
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
		resp := state.handle(ctx, g, msg, remoteIP)
		if len(resp) == 0 {
			continue
		}
		if len(resp) > 0xFFFF {
			return
		}
		_ = conn.SetWriteDeadline(time.Now().Add(tcpCarrierWriteTimeout))
		var outHdr [2]byte
		binary.BigEndian.PutUint16(outHdr[:], uint16(len(resp)))
		if _, err := conn.Write(append(outHdr[:], resp...)); err != nil {
			return
		}
	}
}

func hostOnly(addr string) string {
	host := addr
	if h, _, err := net.SplitHostPort(addr); err == nil {
		host = h
	}
	return strings.Trim(host, "[]")
}

type dnsPending struct {
	total   uint16
	chunks  map[uint16][]byte
	got     int
	bytes   int
	expires time.Time
}

type dnsReply struct {
	chunks  [][]byte
	expires time.Time
}

type dnsBucket struct {
	tokens float64
	last   time.Time
}

// dnsTunnelState tracks per-protocol (UDP or TCP) request assemblies, cached
// reply chunks and per-source-IP query budgets. It is safe for concurrent use
// by TCP connection goroutines.
type dnsTunnelState struct {
	opts     DNSOptions
	now      func() time.Time
	mu       sync.Mutex
	pending  map[string]*dnsPending
	replies  map[string]*dnsReply
	inflight map[string]bool
	buckets  map[string]*dnsBucket
	lastGC   time.Time
}

func newDNSTunnelState(opts DNSOptions) *dnsTunnelState {
	return &dnsTunnelState{
		opts: opts.withDefaults(), now: time.Now,
		pending: make(map[string]*dnsPending), replies: make(map[string]*dnsReply),
		inflight: make(map[string]bool), buckets: make(map[string]*dnsBucket),
	}
}

func (s *dnsTunnelState) allow(ip string) bool {
	if ip == "" {
		ip = "unknown"
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	b, ok := s.buckets[ip]
	if !ok {
		if len(s.buckets) > 4096 {
			for k, v := range s.buckets {
				if now.Sub(v.last) > 2*time.Minute {
					delete(s.buckets, k)
				}
			}
		}
		b = &dnsBucket{tokens: float64(s.opts.Burst), last: now}
		s.buckets[ip] = b
	}
	elapsed := now.Sub(b.last).Seconds()
	if elapsed > 0 {
		b.tokens += elapsed * s.opts.QueriesPerSecond
		if b.tokens > float64(s.opts.Burst) {
			b.tokens = float64(s.opts.Burst)
		}
		b.last = now
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

func (s *dnsTunnelState) gcLocked(now time.Time) {
	if now.Sub(s.lastGC) < time.Second && len(s.pending) < s.opts.MaxPending && len(s.replies) < s.opts.MaxReplies {
		return
	}
	s.lastGC = now
	for k, p := range s.pending {
		if now.After(p.expires) {
			delete(s.pending, k)
		}
	}
	for k, r := range s.replies {
		if now.After(r.expires) {
			delete(s.replies, k)
		}
	}
}

func (s *dnsTunnelState) key(mid uint16, ip string) string {
	return fmt.Sprintf("%04x|%s", mid, ip)
}

// handle processes one DNS query message and returns the DNS response bytes,
// or nil when the query should be ignored (non-tunnel, malformed, rate
// limited, duplicate in-flight, or expired reference).
func (s *dnsTunnelState) handle(ctx context.Context, g *Gateway, msg []byte, remoteIP string) []byte {
	if !s.allow(remoteIP) {
		return nil
	}
	q, err := dnstunnel.DecodeQuery(msg)
	if err != nil {
		return nil
	}
	key := s.key(q.Mid, remoteIP)
	now := s.now()
	if q.Fetch {
		s.mu.Lock()
		s.gcLocked(now)
		reply := s.replies[key]
		if reply == nil || int(q.Seq) >= len(reply.chunks) {
			s.mu.Unlock()
			return nil
		}
		chunk := reply.chunks[q.Seq]
		total := uint16(len(reply.chunks))
		s.mu.Unlock()
		resp, err := dnstunnel.EncodeResponse(msg, q.Mid, total, q.Seq, 0, chunk, s.opts.TTL)
		if err != nil {
			return nil
		}
		return resp
	}

	s.mu.Lock()
	s.gcLocked(now)
	if _, done := s.replies[key]; done {
		// Duplicate data query after completion: answer as an ack so the
		// client can proceed to fetch chunks; it will retry on its own if
		// the reply cache expired.
		s.mu.Unlock()
		resp, _ := dnstunnel.EncodeResponse(msg, q.Mid, 0, q.Seq, 0, nil, s.opts.TTL)
		return resp
	}
	if s.inflight[key] {
		s.mu.Unlock()
		return nil
	}
	p := s.pending[key]
	if p == nil {
		if len(s.pending) >= s.opts.MaxPending {
			s.mu.Unlock()
			return nil
		}
		p = &dnsPending{total: q.Total, chunks: make(map[uint16][]byte), expires: now.Add(s.opts.PendingTTL)}
		s.pending[key] = p
	}
	if p.total != q.Total {
		s.mu.Unlock()
		return nil
	}
	if _, dup := p.chunks[q.Seq]; !dup {
		if p.bytes+len(q.Chunk) > s.opts.MaxMessageBytes {
			delete(s.pending, key)
			s.mu.Unlock()
			return nil
		}
		p.chunks[q.Seq] = q.Chunk
		p.bytes += len(q.Chunk)
		p.got++
	}
	if p.got < int(p.total) {
		s.mu.Unlock()
		resp, _ := dnstunnel.EncodeResponse(msg, q.Mid, 0, q.Seq, 0, nil, s.opts.TTL)
		return resp
	}
	// All chunks received: assemble in sequence order and process outside the
	// lock. Mark inflight so concurrent duplicates are dropped.
	frame := make([]byte, 0, p.bytes)
	for i := uint16(0); i < p.total; i++ {
		chunk, ok := p.chunks[i]
		if !ok {
			delete(s.pending, key)
			s.mu.Unlock()
			return nil
		}
		frame = append(frame, chunk...)
	}
	delete(s.pending, key)
	s.inflight[key] = true
	s.mu.Unlock()

	replyFrame := g.processActionFrame(ctx, frame)
	status := byte(0)
	chunks := dnstunnel.SplitChunks(replyFrame, dnstunnel.MaxReplyChunkBytes)
	if len(chunks) > 4096 {
		status = 1
		chunks = [][]byte{[]byte("gateway: dns reply too large")}
	}

	s.mu.Lock()
	delete(s.inflight, key)
	if len(s.replies) >= s.opts.MaxReplies {
		oldestKey := ""
		var oldest time.Time
		for k, r := range s.replies {
			if oldestKey == "" || r.expires.Before(oldest) {
				oldestKey, oldest = k, r.expires
			}
		}
		if oldestKey != "" {
			delete(s.replies, oldestKey)
		}
	}
	s.replies[key] = &dnsReply{chunks: chunks, expires: now.Add(s.opts.ReplyTTL)}
	s.mu.Unlock()

	resp, err := dnstunnel.EncodeResponse(msg, q.Mid, uint16(len(chunks)), 0, status, chunks[0], s.opts.TTL)
	if err != nil {
		return nil
	}
	return resp
}
