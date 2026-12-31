package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cyberstrike/cyberstrike/internal/store"
)

// implantListenerManager owns additional carrier sockets for logical listeners
// whose advertised URL is not covered by the bootstrap --implant-addr socket.
// Plain-HTTP-family schemes (http, ws, doh+http) bind an HTTP gateway socket;
// raw tcp:// listeners bind a length-prefixed TCP carrier socket; dns://
// listeners bind a UDP socket plus a TCP socket for the DNS TXT tunnel. TLS schemes
// (https, wss, doh, dohs) are advertised only and terminated by an edge
// gateway or reverse proxy. A single Gateway handler can safely serve many
// ports because handshake authentication resolves the implant and its listener
// identity from the database.
type implantListenerManager struct {
	mu          sync.Mutex
	handler     http.Handler
	tcpServe    func(context.Context, net.Listener) error
	dnsServeUDP func(context.Context, net.PacketConn) error
	dnsServeTCP func(context.Context, net.Listener) error
	logger      *slog.Logger
	baseAddr    string
	baseHost    string
	basePort    string
	baseTCPHost string
	baseTCPPort string
	baseDNSHost string
	baseDNSPort string
	servers     map[string]*implantHTTPServer
	tcpServers  map[string]*implantTCPServer
	dnsServers  map[string]*implantDNSServer
	closed      bool
}

type implantHTTPServer struct {
	addr string
	ln   net.Listener
	srv  *http.Server
}

type implantTCPServer struct {
	addr   string
	ln     net.Listener
	cancel context.CancelFunc
}

type implantDNSServer struct {
	addr   string
	pc     net.PacketConn
	ln     net.Listener
	cancel context.CancelFunc
}

func newImplantListenerManager(handler http.Handler, base net.Listener, logger *slog.Logger) *implantListenerManager {
	if logger == nil {
		logger = slog.Default()
	}
	host, port, err := net.SplitHostPort(base.Addr().String())
	if err != nil {
		host = base.Addr().String()
		port = ""
	}
	return &implantListenerManager{
		handler: handler, logger: logger, baseAddr: base.Addr().String(),
		baseHost: normalizeListenerHost(host), basePort: port,
		servers: make(map[string]*implantHTTPServer), tcpServers: make(map[string]*implantTCPServer),
		dnsServers: make(map[string]*implantDNSServer),
	}
}

// SetTCPCarrier wires the raw TCP carrier handler and the optional bootstrap
// --implant-tcp-addr listener. Listeners advertised on the bootstrap TCP
// address reuse that socket instead of binding a duplicate one.
func (m *implantListenerManager) SetTCPCarrier(serve func(context.Context, net.Listener) error, base net.Listener) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.tcpServe = serve
	if base == nil {
		return
	}
	host, port, err := net.SplitHostPort(base.Addr().String())
	if err != nil {
		return
	}
	m.baseTCPHost = normalizeListenerHost(host)
	m.baseTCPPort = port
}

// SetDNSCarrier wires the DNS TXT tunnel handlers and the optional bootstrap
// --implant-dns-addr sockets. Listeners advertised on the bootstrap DNS
// address reuse those sockets instead of binding duplicate ones.
func (m *implantListenerManager) SetDNSCarrier(udpServe func(context.Context, net.PacketConn) error, tcpServe func(context.Context, net.Listener) error, baseUDP net.PacketConn, baseTCP net.Listener) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.dnsServeUDP = udpServe
	m.dnsServeTCP = tcpServe
	var baseAddr string
	if baseTCP != nil {
		baseAddr = baseTCP.Addr().String()
	} else if baseUDP != nil {
		baseAddr = baseUDP.LocalAddr().String()
	}
	if baseAddr == "" {
		return
	}
	host, port, err := net.SplitHostPort(baseAddr)
	if err != nil {
		return
	}
	m.baseDNSHost = normalizeListenerHost(host)
	m.baseDNSPort = port
}

func normalizeListenerHost(host string) string {
	h := strings.Trim(strings.TrimSpace(host), "[]")
	if strings.EqualFold(h, "localhost") {
		return "127.0.0.1"
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.String()
	}
	return strings.ToLower(h)
}

func resolveListenerBindAddr(u *url.URL, defaultPort string) (addr, host, port string, err error) {
	host = normalizeListenerHost(u.Hostname())
	port = u.Port()
	if port == "" {
		port = defaultPort
	}
	portNum, err := strconv.Atoi(port)
	if err != nil || portNum < 1 || portNum > 65535 {
		return "", "", "", fmt.Errorf("invalid listener port %q", port)
	}
	bindHost := host
	if net.ParseIP(bindHost) == nil {
		tcpAddr, resolveErr := net.ResolveTCPAddr("tcp", net.JoinHostPort(bindHost, port))
		if resolveErr != nil {
			return "", "", "", fmt.Errorf("cannot resolve listener host %q: %w", host, resolveErr)
		}
		if tcpAddr.IP == nil {
			return "", "", "", fmt.Errorf("cannot resolve listener host %q", host)
		}
		bindHost = tcpAddr.IP.String()
	}
	return net.JoinHostPort(bindHost, port), bindHost, port, nil
}

// listenerHTTPBindAddress resolves an advertised URL served by the plain-HTTP
// gateway handler to the concrete local address that should be bound. Only
// http://, ws:// and doh+http:// use this socket; TLS-terminated schemes,
// TCP, pipe, etc. return skip=true and are managed elsewhere.
func listenerHTTPBindAddress(rawURL string) (addr, host, port string, skip bool, err error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Hostname() == "" {
		return "", "", "", false, fmt.Errorf("invalid listener URL")
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "ws", "doh+http":
	default:
		return "", "", "", true, nil
	}
	addr, host, port, err = resolveListenerBindAddr(u, "80")
	return addr, host, port, false, err
}

// listenerTCPBindAddress resolves a tcp:// listener URL to the concrete local
// TCP address that should be bound by the raw TCP carrier.
func listenerTCPBindAddress(rawURL string) (addr, host, port string, skip bool, err error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Hostname() == "" {
		return "", "", "", false, fmt.Errorf("invalid listener URL")
	}
	if !strings.EqualFold(u.Scheme, "tcp") {
		return "", "", "", true, nil
	}
	if u.Port() == "" {
		return "", "", "", false, fmt.Errorf("tcp listener URL requires host:port")
	}
	addr, host, port, err = resolveListenerBindAddr(u, "")
	return addr, host, port, false, err
}

func listenerAddrCovers(baseHost, basePort, host, port string) bool {
	if basePort == "" || basePort != port {
		return false
	}
	baseIP := net.ParseIP(normalizeListenerHost(baseHost))
	reqIP := net.ParseIP(normalizeListenerHost(host))
	if baseIP != nil && baseIP.IsUnspecified() {
		return true
	}
	if reqIP != nil && reqIP.IsUnspecified() {
		return false
	}
	if baseIP != nil && reqIP != nil {
		return baseIP.Equal(reqIP)
	}
	return normalizeListenerHost(baseHost) == normalizeListenerHost(host)
}

func (m *implantListenerManager) baseCovers(host, port string) bool {
	return listenerAddrCovers(m.baseHost, m.basePort, host, port)
}

func (m *implantListenerManager) baseTCPCovers(host, port string) bool {
	return listenerAddrCovers(m.baseTCPHost, m.baseTCPPort, host, port)
}

func (m *implantListenerManager) baseDNSCovers(host, port string) bool {
	return listenerAddrCovers(m.baseDNSHost, m.baseDNSPort, host, port)
}

// EnsureURL makes the carrier socket advertised by a listener actually
// reachable. It is idempotent and serializes concurrent listener creation.
func (m *implantListenerManager) EnsureURL(rawURL string) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Hostname() == "" {
		return fmt.Errorf("invalid listener URL")
	}
	if strings.EqualFold(u.Scheme, "tcp") {
		return m.ensureTCP(rawURL)
	}
	if strings.EqualFold(u.Scheme, "dns") {
		return m.ensureDNS(rawURL)
	}
	addr, host, port, skip, err := listenerHTTPBindAddress(rawURL)
	if err != nil {
		return err
	}
	if skip {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return errors.New("implant listener manager is shut down")
	}
	if m.baseCovers(host, port) {
		return nil
	}
	if _, ok := m.servers[addr]; ok {
		return nil
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("cannot bind %s: %w", addr, err)
	}
	srv := &http.Server{Handler: m.handler, ReadHeaderTimeout: 10 * time.Second}
	m.servers[addr] = &implantHTTPServer{addr: addr, ln: ln, srv: srv}
	go func() {
		if serveErr := srv.Serve(ln); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			m.logger.Error("dynamic implant listener stopped", "addr", addr, "err", serveErr)
		}
	}()
	m.logger.Info("implant listener bound", "addr", addr, "url", rawURL)
	return nil
}

func (m *implantListenerManager) ensureTCP(rawURL string) error {
	addr, host, port, skip, err := listenerTCPBindAddress(rawURL)
	if err != nil {
		return err
	}
	if skip {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return errors.New("implant listener manager is shut down")
	}
	if m.baseTCPCovers(host, port) {
		return nil
	}
	if _, ok := m.tcpServers[addr]; ok {
		return nil
	}
	if m.tcpServe == nil {
		return errors.New("tcp carrier handler is not configured")
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("cannot bind %s: %w", addr, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	m.tcpServers[addr] = &implantTCPServer{addr: addr, ln: ln, cancel: cancel}
	go func() {
		if serveErr := m.tcpServe(ctx, ln); serveErr != nil && !errors.Is(serveErr, net.ErrClosed) && ctx.Err() == nil {
			m.logger.Error("dynamic implant tcp listener stopped", "addr", addr, "err", serveErr)
		}
	}()
	m.logger.Info("implant tcp listener bound", "addr", addr, "url", rawURL)
	return nil
}

func (m *implantListenerManager) ensureDNS(rawURL string) error {
	addr, host, port, skip, err := listenerDNSBindAddress(rawURL)
	if err != nil {
		return err
	}
	if skip {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return errors.New("implant listener manager is shut down")
	}
	if m.baseDNSCovers(host, port) {
		return nil
	}
	if _, ok := m.dnsServers[addr]; ok {
		return nil
	}
	if m.dnsServeUDP == nil || m.dnsServeTCP == nil {
		return errors.New("dns tunnel handler is not configured")
	}
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return fmt.Errorf("cannot bind udp %s: %w", addr, err)
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		_ = pc.Close()
		return fmt.Errorf("cannot bind tcp %s: %w", addr, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	m.dnsServers[addr] = &implantDNSServer{addr: addr, pc: pc, ln: ln, cancel: cancel}
	go func() {
		if serveErr := m.dnsServeUDP(ctx, pc); serveErr != nil && !errors.Is(serveErr, net.ErrClosed) && ctx.Err() == nil {
			m.logger.Error("dynamic implant dns udp listener stopped", "addr", addr, "err", serveErr)
		}
	}()
	go func() {
		if serveErr := m.dnsServeTCP(ctx, ln); serveErr != nil && !errors.Is(serveErr, net.ErrClosed) && ctx.Err() == nil {
			m.logger.Error("dynamic implant dns tcp listener stopped", "addr", addr, "err", serveErr)
		}
	}()
	m.logger.Info("implant dns listener bound", "addr", addr, "url", rawURL)
	return nil
}

// ReleaseURL closes the dynamic carrier socket previously opened for rawURL.
// Sockets covered by the bootstrap --implant-addr / --implant-tcp-addr sockets
// are never closed and releasing an unknown or already released URL is a no-op.
func (m *implantListenerManager) ReleaseURL(rawURL string) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Hostname() == "" {
		return
	}
	if strings.EqualFold(u.Scheme, "tcp") {
		m.releaseTCP(rawURL)
		return
	}
	if strings.EqualFold(u.Scheme, "dns") {
		m.releaseDNS(rawURL)
		return
	}
	addr, host, port, skip, err := listenerHTTPBindAddress(rawURL)
	if err != nil || skip {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.baseCovers(host, port) {
		return
	}
	srv, ok := m.servers[addr]
	if !ok {
		return
	}
	delete(m.servers, addr)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := srv.srv.Shutdown(ctx); err != nil {
		_ = srv.srv.Close()
	}
	m.logger.Info("implant listener released", "addr", addr, "url", rawURL)
}

func (m *implantListenerManager) releaseTCP(rawURL string) {
	addr, host, port, skip, err := listenerTCPBindAddress(rawURL)
	if err != nil || skip {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.baseTCPCovers(host, port) {
		return
	}
	srv, ok := m.tcpServers[addr]
	if !ok {
		return
	}
	delete(m.tcpServers, addr)
	srv.cancel()
	_ = srv.ln.Close()
	m.logger.Info("implant tcp listener released", "addr", addr, "url", rawURL)
}

func (m *implantListenerManager) releaseDNS(rawURL string) {
	addr, host, port, skip, err := listenerDNSBindAddress(rawURL)
	if err != nil || skip {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.baseDNSCovers(host, port) {
		return
	}
	srv, ok := m.dnsServers[addr]
	if !ok {
		return
	}
	delete(m.dnsServers, addr)
	srv.cancel()
	_ = srv.pc.Close()
	_ = srv.ln.Close()
	m.logger.Info("implant dns listener released", "addr", addr, "url", rawURL)
}

type savedListenerBinding struct {
	listenerID string
	url        string
}

// EnsureExisting restores bindings for active listeners after a restart.
// Individual bind failures are logged and do not abort Teamserver startup.
func (m *implantListenerManager) EnsureExisting(ctx context.Context, st *store.Store) error {
	rows, err := st.DB().QueryContext(ctx, `
SELECT listener_id, url FROM listeners WHERE status = 'ACTIVE' ORDER BY created_at`)
	if err != nil {
		return err
	}
	var saved []savedListenerBinding
	for rows.Next() {
		var item savedListenerBinding
		if err := rows.Scan(&item.listenerID, &item.url); err != nil {
			rows.Close()
			return err
		}
		saved = append(saved, item)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	for _, item := range saved {
		if err := m.EnsureURL(item.url); err != nil {
			m.logger.Warn("could not restore listener binding",
				"listener_id", item.listenerID, "url", item.url, "err", err)
		}
	}
	return nil
}

func (m *implantListenerManager) Shutdown(ctx context.Context) error {
	m.mu.Lock()
	m.closed = true
	servers := make([]*implantHTTPServer, 0, len(m.servers))
	for _, srv := range m.servers {
		servers = append(servers, srv)
	}
	m.servers = make(map[string]*implantHTTPServer)
	tcpServers := make([]*implantTCPServer, 0, len(m.tcpServers))
	for _, srv := range m.tcpServers {
		tcpServers = append(tcpServers, srv)
	}
	m.tcpServers = make(map[string]*implantTCPServer)
	dnsServers := make([]*implantDNSServer, 0, len(m.dnsServers))
	for _, srv := range m.dnsServers {
		dnsServers = append(dnsServers, srv)
	}
	m.dnsServers = make(map[string]*implantDNSServer)
	m.mu.Unlock()
	var errs []error
	for _, srv := range tcpServers {
		srv.cancel()
		_ = srv.ln.Close()
	}
	for _, srv := range dnsServers {
		srv.cancel()
		_ = srv.pc.Close()
		_ = srv.ln.Close()
	}
	for _, srv := range servers {
		if err := srv.srv.Shutdown(ctx); err != nil {
			_ = srv.srv.Close()
			errs = append(errs, fmt.Errorf("shutdown %s: %w", srv.addr, err))
		}
	}
	return errors.Join(errs...)
}
