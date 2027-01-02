package edge

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/shaping"
)

const (
	maxRequestBytes          = 4 << 20
	edgeForwardTimeout       = 30 * time.Second
	edgeWebSocketIdleTimeout = 2 * time.Minute
)

var decoyHTML = []byte(`<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Operations Portal</title>
<style>body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;margin:0;background:#f5f7fa;color:#1f2937}
header{background:#0f172a;color:#fff;padding:18px 32px}main{max-width:860px;margin:48px auto;padding:0 24px}
.card{background:#fff;border:1px solid #e5e7eb;border-radius:10px;padding:28px;box-shadow:0 2px 8px rgba(15,23,42,.06)}
h1{font-size:22px;margin:0}li{margin:10px 0}code{background:#f3f4f6;padding:2px 6px;border-radius:4px}</style></head>
<body><header><h1>Operations Portal</h1></header><main><div class="card">
<p>This portal provides service status, API documentation and change management links for internal teams.</p>
<ul><li>Service status: <code>operational</code></li><li>API version: <code>v2</code></li>
<li>Documentation and support requests are available through the service desk.</li></ul>
<p>Please contact your administrator if you need access to restricted resources.</p>
</div></main></body></html>`)

type counters struct {
	total          atomic.Uint64
	admitted       atomic.Uint64
	decoy          atomic.Uint64
	replayRejected atomic.Uint64
	tlsRejected    atomic.Uint64
	asnRejected    atomic.Uint64
	backhaulErrors atomic.Uint64
}

type namedNet struct {
	name string
	ipn  *net.IPNet
}

// Gateway is the memory-only L1 edge HTTP/1.1 + HTTP/2 + WebSocket server.
type Gateway struct {
	cfg    Config
	logger *slog.Logger
	fwd    Forwarder
	ownFwd *remoteBackhaul

	fpStore *fingerprintStore
	replay  *replayGuard

	allowedJA3 map[string]bool
	blockedJA3 map[string]bool
	blockedIPs []*net.IPNet
	blockedASN []namedNet

	decoyTarget *url.URL
	decoyProxy  *httputil.ReverseProxy

	counters counters
	upgrader websocket.Upgrader

	ctx       context.Context
	cancel    context.CancelFunc
	httpSrv   *http.Server
	ln        net.Listener
	wg        sync.WaitGroup
	closeOnce sync.Once
	addr      atomic.Value
}

// New creates an edge Gateway with a real mTLS backhaul client.
func New(cfg Config, logger *slog.Logger) (*Gateway, error) {
	if err := cfg.Normalize(); err != nil {
		return nil, err
	}
	if logger == nil {
		logger = slog.Default()
	}
	fwd, err := newRemoteBackhaul(cfg, logger)
	if err != nil {
		return nil, err
	}
	g, err := newGateway(cfg, fwd, logger)
	if err != nil {
		_ = fwd.Close()
		return nil, err
	}
	g.ownFwd = fwd
	return g, nil
}

func newGateway(cfg Config, fwd Forwarder, logger *slog.Logger) (*Gateway, error) {
	if logger == nil {
		logger = slog.Default()
	}
	ctx, cancel := context.WithCancel(context.Background())
	g := &Gateway{
		cfg: cfg, logger: logger, fwd: fwd,
		fpStore: newFingerprintStore(), replay: newReplayGuard(),
		allowedJA3: make(map[string]bool), blockedJA3: make(map[string]bool),
		ctx: ctx, cancel: cancel,
	}
	g.upgrader = websocket.Upgrader{
		ReadBufferSize: 4096, WriteBufferSize: 4096,
		CheckOrigin: func(*http.Request) bool { return true },
	}
	for _, fp := range cfg.AllowedJA3 {
		if fp = strings.ToLower(strings.TrimSpace(fp)); fp != "" {
			g.allowedJA3[fp] = true
		}
	}
	for _, fp := range cfg.BlockedJA3 {
		if fp = strings.ToLower(strings.TrimSpace(fp)); fp != "" {
			g.blockedJA3[fp] = true
		}
	}
	for _, raw := range cfg.BlockedCIDRs {
		ipn, err := parseCIDR(raw)
		if err != nil {
			cancel()
			return nil, fmt.Errorf("edge: blocked_cidrs: %w", err)
		}
		g.blockedIPs = append(g.blockedIPs, ipn)
	}
	for asn, cidrs := range cfg.ASNBlocklist {
		for _, raw := range cidrs {
			ipn, err := parseCIDR(raw)
			if err != nil {
				cancel()
				return nil, fmt.Errorf("edge: asn_blocklist[%s]: %w", asn, err)
			}
			g.blockedASN = append(g.blockedASN, namedNet{name: asn, ipn: ipn})
		}
	}
	if strings.TrimSpace(cfg.DecoyURL) != "" {
		u, err := url.Parse(cfg.DecoyURL)
		if err != nil || u.Scheme == "" || u.Host == "" {
			cancel()
			return nil, errors.New("edge: invalid decoy_url")
		}
		g.decoyTarget = u
		target := u
		proxy := httputil.NewSingleHostReverseProxy(target)
		proxy.ErrorHandler = func(w http.ResponseWriter, r *http.Request, _ error) {
			writeBuiltinDecoy(w, r)
		}
		orig := proxy.Director
		proxy.Director = func(r *http.Request) {
			orig(r)
			r.Host = target.Host
		}
		g.decoyProxy = proxy
	}
	return g, nil
}

func parseCIDR(raw string) (*net.IPNet, error) {
	raw = strings.TrimSpace(raw)
	if !strings.Contains(raw, "/") {
		ip := net.ParseIP(raw)
		if ip == nil {
			return nil, fmt.Errorf("invalid IP/CIDR %q", raw)
		}
		if ip.To4() != nil {
			raw += "/32"
		} else {
			raw += "/128"
		}
	}
	_, ipn, err := net.ParseCIDR(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid CIDR %q", raw)
	}
	return ipn, nil
}

// Start binds the public TLS listener (HTTP/1.1 + HTTP/2 + WebSocket) and
// begins background telemetry. It returns once the listener is ready.
func (g *Gateway) Start(parent context.Context) error {
	tlsCert, err := g.publicTLSCertificate()
	if err != nil {
		return err
	}
	rawLn, err := net.Listen("tcp", g.cfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("edge: listen %s: %w", g.cfg.ListenAddr, err)
	}
	g.ln = rawLn
	g.addr.Store(rawLn.Addr().String())
	fpLn := &fingerprintListener{Listener: rawLn, store: g.fpStore}
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{tlsCert},
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"h2", "http/1.1"},
	}
	g.httpSrv = &http.Server{
		Handler:           g,
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 10 * time.Second,
		ConnState: func(c net.Conn, state http.ConnState) {
			if state == http.StateClosed || state == http.StateHijacked {
				g.fpStore.delete(c.RemoteAddr().String())
			}
		},
	}
	g.wg.Add(2)
	go func() {
		defer g.wg.Done()
		err := g.httpSrv.ServeTLS(fpLn, "", "")
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			g.logger.Error("edge public server stopped", "err", err)
		}
	}()
	go func() {
		defer g.wg.Done()
		g.telemetryLoop()
	}()
	if parent != nil {
		go func() {
			select {
			case <-parent.Done():
				_ = g.Close()
			case <-g.ctx.Done():
			}
		}()
	}
	g.logger.Info("edge gateway started", "edge_id", g.cfg.EdgeID, "listen", g.Addr(), "backhaul", g.cfg.BackhaulAddr)
	return nil
}

// Addr returns the bound public listen address.
func (g *Gateway) Addr() string {
	if v := g.addr.Load(); v != nil {
		if s, ok := v.(string); ok {
			return s
		}
	}
	if g.ln != nil {
		return g.ln.Addr().String()
	}
	return g.cfg.ListenAddr
}

// Close stops the public server, telemetry and the backhaul stream.
func (g *Gateway) Close() error {
	var err error
	g.closeOnce.Do(func() {
		g.cancel()
		if g.httpSrv != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			err = g.httpSrv.Shutdown(ctx)
			cancel()
		}
		if g.ln != nil {
			_ = g.ln.Close()
		}
		if g.ownFwd != nil {
			_ = g.ownFwd.Close()
		}
		g.wg.Wait()
	})
	return err
}

func (g *Gateway) publicTLSCertificate() (tls.Certificate, error) {
	if strings.TrimSpace(g.cfg.PublicTLSCertPEM) != "" && strings.TrimSpace(g.cfg.PublicTLSKeyPEM) != "" {
		cert, err := tls.X509KeyPair([]byte(g.cfg.PublicTLSCertPEM), []byte(g.cfg.PublicTLSKeyPEM))
		if err != nil {
			return tls.Certificate{}, fmt.Errorf("edge: load public TLS certificate: %w", err)
		}
		return cert, nil
	}
	// Ephemeral in-memory self-signed certificate: the outer TLS layer is a
	// disposable decoy; L2 Noise_IK is the real authentication boundary.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 127)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return tls.Certificate{}, err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	g.counters.total.Add(1)
	g.handle(w, r)
}

type admittedRequest struct {
	snapshot ProfileSnapshot
}

func (g *Gateway) admit(r *http.Request, method string) (*admittedRequest, string) {
	if g.fwd.Revoked() {
		return nil, "revoked"
	}
	ip := remoteIP(r.RemoteAddr)
	if ip != nil {
		for _, n := range g.blockedIPs {
			if n.Contains(ip) {
				return nil, "asn"
			}
		}
		for _, n := range g.blockedASN {
			if n.ipn.Contains(ip) {
				return nil, "asn"
			}
		}
	}
	fp := g.fpStore.get(r.RemoteAddr)
	if fp == "unknown" || g.blockedJA3[fp] {
		return nil, "tls"
	}
	if len(g.allowedJA3) > 0 && !g.allowedJA3[fp] {
		return nil, "tls"
	}
	now := time.Now().UTC()
	for _, snap := range g.fwd.Profiles() {
		if !snap.Spec.HostAllowed(r.Host) || !snap.Spec.MethodAllowed(method) || !snap.Spec.PathAllowed(r.URL.Path) {
			continue
		}
		token := shaping.GateTokenFromRequest(snap.Spec, r.Header, r.URL.Query(), r.URL.RawQuery)
		if _, ok := shaping.VerifyGateToken(snap.Spec, snap.GateKey, snap.ListenerID, snap.Version, token, now); !ok {
			continue
		}
		if g.replay.Seen(token) {
			return nil, "replay"
		}
		return &admittedRequest{snapshot: snap}, ""
	}
	return nil, "gate"
}

func remoteIP(remoteAddr string) net.IP {
	host := remoteAddr
	if h, _, err := net.SplitHostPort(remoteAddr); err == nil {
		host = h
	}
	return net.ParseIP(strings.Trim(host, "[]"))
}

func (g *Gateway) handle(w http.ResponseWriter, r *http.Request) {
	isWS := websocket.IsWebSocketUpgrade(r)
	admitted, failure := g.admit(r, r.Method)
	if admitted == nil {
		g.respondDecoy(w, r, failure)
		return
	}
	if isWS {
		g.handleWebSocket(w, r, admitted)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRequestBytes))
	if err != nil {
		g.respondDecoy(w, r, "decode")
		return
	}
	if isDoHRequest(r) {
		g.forwardDoH(w, r, admitted, body)
		return
	}
	internalPath := internalPathForRequest(admitted.snapshot.Spec, r)
	payload := body
	if internalPath == "/oob/" {
		// OOB chunk requests are already opaque ciphertext; only the L1 gate
		// token is required. Pass the raw body through unchanged.
	} else {
		payload, err = shaping.DecodeRequest(admitted.snapshot.Spec, r.Header, r.URL.RawQuery, body)
		if err != nil {
			g.respondDecoy(w, r, "decode")
			return
		}
	}
	headers := forwardHeadersForRequest(admitted.snapshot.Spec, r, internalPath)
	fwdCtx, cancel := context.WithTimeout(r.Context(), edgeForwardTimeout)
	resp, err := g.fwd.Forward(fwdCtx, &pb.EdgeForwardRequest{
		Method: r.Method, Path: internalPath, Headers: headers, Body: payload,
		RemoteAddr: r.RemoteAddr, TlsFingerprint: g.fpStore.get(r.RemoteAddr),
	})
	cancel()
	if err != nil {
		g.counters.backhaulErrors.Add(1)
		g.respondDecoy(w, r, "backhaul")
		return
	}
	if resp.GetStatusCode() >= 400 {
		g.counters.backhaulErrors.Add(1)
		g.respondDecoy(w, r, "status")
		return
	}
	if internalPath == "/oob/" {
		g.counters.admitted.Add(1)
		for k, v := range resp.GetHeaders() {
			if strings.EqualFold(k, "Content-Length") {
				continue
			}
			w.Header().Set(k, v)
		}
		status := int(resp.GetStatusCode())
		if status == 0 {
			status = http.StatusOK
		}
		w.WriteHeader(status)
		_, _ = w.Write(resp.GetBody())
		return
	}
	status, respHeaders, respBody, err := shaping.EncodeResponse(admitted.snapshot.Spec, resp.GetBody(), time.Now().UTC())
	if err != nil {
		g.respondDecoy(w, r, "encode")
		return
	}
	g.counters.admitted.Add(1)
	for k, v := range respHeaders {
		w.Header().Set(k, v)
	}
	w.WriteHeader(status)
	_, _ = w.Write(respBody)
}

func isDoHRequest(r *http.Request) bool {
	ct := strings.ToLower(strings.TrimSpace(strings.SplitN(r.Header.Get("Content-Type"), ";", 2)[0]))
	return ct == "application/dns-message"
}

// forwardDoH passes an admitted application/dns-message request through to
// the Teamserver DoH endpoint (/v1/doh) verbatim: the Noise envelope inside
// the DNS wire payload stays opaque to the edge.
func (g *Gateway) forwardDoH(w http.ResponseWriter, r *http.Request, admitted *admittedRequest, body []byte) {
	headers := map[string]string{"Content-Type": "application/dns-message"}
	if v := r.Header.Get("Accept"); v != "" {
		headers["Accept"] = v
	}
	ctx, cancel := context.WithTimeout(r.Context(), edgeForwardTimeout)
	resp, err := g.fwd.Forward(ctx, &pb.EdgeForwardRequest{
		Method: http.MethodPost, Path: "/v1/doh", Headers: headers, Body: body,
		RemoteAddr: r.RemoteAddr, TlsFingerprint: g.fpStore.get(r.RemoteAddr),
	})
	cancel()
	if err != nil || resp.GetStatusCode() >= 400 {
		g.counters.backhaulErrors.Add(1)
		g.respondDecoy(w, r, "backhaul")
		return
	}
	g.counters.admitted.Add(1)
	for k, v := range resp.GetHeaders() {
		if strings.EqualFold(k, "Content-Length") {
			continue
		}
		w.Header().Set(k, v)
	}
	status := int(resp.GetStatusCode())
	if status == 0 {
		status = http.StatusOK
	}
	w.WriteHeader(status)
	_, _ = w.Write(resp.GetBody())
}

// internalPathForRequest maps a shaped public request to the Teamserver
// gateway path. OOB chunk transfers (/oob/...) bypass L2 decoding and are
// forwarded verbatim after L1 admission; WebSocket upgrades target /v1/ws.
func internalPathForRequest(spec shaping.Profile, r *http.Request) string {
	if strings.HasPrefix(r.URL.Path, "/oob/") {
		return "/oob/"
	}
	if websocket.IsWebSocketUpgrade(r) {
		return "/v1/ws"
	}
	for _, name := range spec.Upstream.PassthroughHeaders {
		if strings.EqualFold(name, "X-CS-Transport") && r.Header.Get(name) != "" {
			return "/v1/poll"
		}
	}
	return "/v1/handshake"
}

func forwardHeaders(spec shaping.Profile, in http.Header) (map[string]string, string) {
	out := make(map[string]string)
	internalPath := "/v1/handshake"
	for _, name := range spec.Upstream.PassthroughHeaders {
		if v := in.Get(name); v != "" {
			canonical := http.CanonicalHeaderKey(name)
			out[canonical] = v
			if strings.EqualFold(name, "X-CS-Transport") {
				internalPath = "/v1/poll"
			}
		}
	}
	return out, internalPath
}

func forwardHeadersForRequest(spec shaping.Profile, r *http.Request, internalPath string) map[string]string {
	out := make(map[string]string)
	for _, name := range spec.Upstream.PassthroughHeaders {
		if v := r.Header.Get(name); v != "" {
			out[http.CanonicalHeaderKey(name)] = v
		}
	}
	if internalPath == "/oob/" {
		if v := r.Header.Get("Authorization"); v != "" {
			out["Authorization"] = v
		}
		if v := r.Header.Get("Content-Type"); v != "" {
			out["Content-Type"] = v
		}
	}
	return out
}

// extractImplantWSAction detects the Workhorse /v1/ws binary action frame
// carried inside an L1-shaped WebSocket message:
//
//	0x01 + HandshakeMessage
//	0x02 + uint16BE(len(transportID)) + transportID + SealedEnvelope
//
// It returns the action name and the frame body without the action prefix.
// The transportID length prefix is kept for the backhaul handler, which
// parses it when X-CS-WS-Action is set.
func extractImplantWSAction(payload []byte) (string, []byte, bool) {
	if len(payload) < 1 {
		return "", nil, false
	}
	switch payload[0] {
	case 1:
		if len(payload) < 2 {
			return "", nil, false
		}
		return "handshake", payload[1:], true
	case 2:
		if len(payload) < 4 {
			return "", nil, false
		}
		tidLen := int(binary.BigEndian.Uint16(payload[1:3]))
		if tidLen <= 0 || tidLen > 256 || 3+tidLen >= len(payload) {
			return "", nil, false
		}
		return "poll", payload[1:], true
	default:
		return "", nil, false
	}
}

func (g *Gateway) handleWebSocket(w http.ResponseWriter, r *http.Request, admitted *admittedRequest) {
	headers, internalPath := forwardHeaders(admitted.snapshot.Spec, r.Header)
	conn, err := g.upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer conn.Close()
	conn.SetReadLimit(maxRequestBytes)
	_ = conn.SetReadDeadline(time.Now().Add(edgeWebSocketIdleTimeout))
	g.counters.admitted.Add(1)
	fp := g.fpStore.get(r.RemoteAddr)
	for {
		msgType, body, err := conn.ReadMessage()
		if err != nil {
			return
		}
		_ = conn.SetReadDeadline(time.Now().Add(edgeWebSocketIdleTimeout))
		payload, err := shaping.DecodeRequestPayload(admitted.snapshot.Spec, body)
		if err != nil {
			return
		}
		fwdPath := internalPath
		fwdHeaders := headers
		action, actionBody, actionMode := extractImplantWSAction(payload)
		if actionMode {
			payload = actionBody
			fwdPath = "/v1/ws"
			fwdHeaders = make(map[string]string, len(headers)+1)
			for k, v := range headers {
				fwdHeaders[k] = v
			}
			fwdHeaders["X-CS-WS-Action"] = action
		}
		ctx, cancel := context.WithTimeout(r.Context(), edgeForwardTimeout)
		resp, err := g.fwd.Forward(ctx, &pb.EdgeForwardRequest{
			Method: http.MethodPost, Path: fwdPath, Headers: fwdHeaders, Body: payload,
			RemoteAddr: r.RemoteAddr, TlsFingerprint: fp,
		})
		cancel()
		if err != nil || resp.GetStatusCode() >= 400 {
			g.counters.backhaulErrors.Add(1)
			status := int32(http.StatusBadGateway)
			errMsg := "edge backhaul error"
			if resp != nil && resp.GetStatusCode() >= 400 {
				status = resp.GetStatusCode()
				errMsg = strings.TrimSpace(string(resp.GetBody()))
				if errMsg == "" {
					errMsg = fmt.Sprintf("edge upstream status %d", status)
				}
			}
			if actionMode {
				// Mirror the gateway /v1/ws error frame inside the shaped
				// WebSocket reply so the implant can observe the real status
				// (401/409/bad request) instead of only seeing a closed socket.
				msgBytes := []byte(errMsg)
				if len(msgBytes) > 2048 {
					msgBytes = msgBytes[:2048]
				}
				gwErr := make([]byte, 3+len(msgBytes))
				gwErr[0] = 1
				binary.BigEndian.PutUint16(gwErr[1:3], uint16(status))
				copy(gwErr[3:], msgBytes)
				_, _, errBody, encErr := shaping.EncodeResponse(admitted.snapshot.Spec, gwErr, time.Now().UTC())
				if encErr == nil {
					_ = conn.SetWriteDeadline(time.Now().Add(edgeWebSocketIdleTimeout))
					if writeErr := conn.WriteMessage(websocket.BinaryMessage, errBody); writeErr == nil && err == nil {
						continue
					}
				}
				return
			}
			_ = conn.SetWriteDeadline(time.Now().Add(time.Second))
			_ = conn.WriteControl(websocket.CloseMessage,
				websocket.FormatCloseMessage(int(status), "upstream error"), time.Now().Add(time.Second))
			_ = conn.WriteMessage(websocket.CloseMessage,
				websocket.FormatCloseMessage(websocket.CloseInternalServerErr, "upstream error"))
			return
		}
		outType := msgType
		if outType != websocket.TextMessage && outType != websocket.BinaryMessage {
			outType = websocket.TextMessage
		}
		_, _, respBody, err := shaping.EncodeResponse(admitted.snapshot.Spec, resp.GetBody(), time.Now().UTC())
		if err != nil {
			return
		}
		_ = conn.SetWriteDeadline(time.Now().Add(edgeWebSocketIdleTimeout))
		if err := conn.WriteMessage(outType, respBody); err != nil {
			return
		}
	}
}

func (g *Gateway) respondDecoy(w http.ResponseWriter, r *http.Request, category string) {
	g.counters.decoy.Add(1)
	switch category {
	case "replay":
		g.counters.replayRejected.Add(1)
	case "tls":
		g.counters.tlsRejected.Add(1)
	case "asn":
		g.counters.asnRejected.Add(1)
	}
	if g.decoyProxy != nil {
		g.decoyProxy.ServeHTTP(w, r)
		return
	}
	writeBuiltinDecoy(w, r)
}

func writeBuiltinDecoy(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(decoyHTML)
	}
}

func (g *Gateway) telemetryLoop() {
	ticker := time.NewTicker(g.cfg.TelemetryInterval())
	defer ticker.Stop()
	for {
		select {
		case <-g.ctx.Done():
			return
		case <-ticker.C:
			g.fwd.SendTelemetry(g.ctx, &pb.EdgeTelemetry{
				TotalRequests:    g.counters.total.Load(),
				AdmittedRequests: g.counters.admitted.Load(),
				DecoyRequests:    g.counters.decoy.Load(),
				ReplayRejected:   g.counters.replayRejected.Load(),
				TlsRejected:      g.counters.tlsRejected.Load(),
				AsnRejected:      g.counters.asnRejected.Load(),
				Counters:         map[string]uint64{"backhaul_errors": g.counters.backhaulErrors.Load()},
			})
		}
	}
}
