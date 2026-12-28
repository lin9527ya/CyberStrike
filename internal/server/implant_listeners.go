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

// implantListenerManager owns additional plain-HTTP sockets for logical
// listeners whose advertised URL is not covered by the bootstrap
// --implant-addr socket. A single Gateway handler can safely serve many
// ports because handshake authentication resolves the implant and its
// listener identity from the database.
type implantListenerManager struct {
	mu       sync.Mutex
	handler  http.Handler
	logger   *slog.Logger
	baseAddr string
	baseHost string
	basePort string
	servers  map[string]*implantHTTPServer
	closed   bool
}

type implantHTTPServer struct {
	addr string
	ln   net.Listener
	srv  *http.Server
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
		servers: make(map[string]*implantHTTPServer),
	}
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

// listenerHTTPBindAddress resolves an advertised http:// listener URL to the
// concrete local address that should be bound. Non-HTTP schemes (https via an
// edge/terminator, pipe, etc.) return skip=true and are managed elsewhere.
func listenerHTTPBindAddress(rawURL string) (addr, host, port string, skip bool, err error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Hostname() == "" {
		return "", "", "", false, fmt.Errorf("invalid listener URL")
	}
	if !strings.EqualFold(u.Scheme, "http") {
		return "", "", "", true, nil
	}
	host = normalizeListenerHost(u.Hostname())
	port = u.Port()
	if port == "" {
		port = "80"
	}
	portNum, err := strconv.Atoi(port)
	if err != nil || portNum < 1 || portNum > 65535 {
		return "", "", "", false, fmt.Errorf("invalid listener port %q", port)
	}
	bindHost := host
	if net.ParseIP(bindHost) == nil {
		tcpAddr, resolveErr := net.ResolveTCPAddr("tcp", net.JoinHostPort(bindHost, port))
		if resolveErr != nil {
			return "", "", "", false, fmt.Errorf("cannot resolve listener host %q: %w", host, resolveErr)
		}
		if tcpAddr.IP == nil {
			return "", "", "", false, fmt.Errorf("cannot resolve listener host %q", host)
		}
		bindHost = tcpAddr.IP.String()
	}
	return net.JoinHostPort(bindHost, port), bindHost, port, false, nil
}

func (m *implantListenerManager) baseCovers(host, port string) bool {
	if m.basePort != port {
		return false
	}
	baseIP := net.ParseIP(normalizeListenerHost(m.baseHost))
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
	return normalizeListenerHost(m.baseHost) == normalizeListenerHost(host)
}

// EnsureURL makes the HTTP port advertised by a listener actually reachable.
// It is idempotent and serializes concurrent listener creation.
func (m *implantListenerManager) EnsureURL(rawURL string) error {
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

// ReleaseURL closes the dynamic HTTP socket previously opened for rawURL.
// Ports covered by the bootstrap --implant-addr socket are never closed and
// releasing an unknown or already released URL is a no-op.
func (m *implantListenerManager) ReleaseURL(rawURL string) {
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

type savedListenerBinding struct {
	listenerID string
	url        string
}

// EnsureExisting restores bindings for active listeners after a restart.
// Individual bind failures are logged and do not abort Teamserver startup.
func (m *implantListenerManager) EnsureExisting(ctx context.Context, st *store.Store) error {
	rows, err := st.DB().QueryContext(ctx, `
SELECT listener_id, url FROM listeners WHERE status = 'ACTIVE' AND kind = 'HTTP' ORDER BY created_at`)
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
			m.logger.Warn("could not restore listener port binding",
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
	m.mu.Unlock()
	var errs []error
	for _, srv := range servers {
		if err := srv.srv.Shutdown(ctx); err != nil {
			_ = srv.srv.Close()
			errs = append(errs, fmt.Errorf("shutdown %s: %w", srv.addr, err))
		}
	}
	return errors.Join(errs...)
}
