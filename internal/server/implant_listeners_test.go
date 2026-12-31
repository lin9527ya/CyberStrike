package server

import (
	"context"
	"database/sql"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestImplantListenerManagerBindsAdvertisedPort(t *testing.T) {
	base, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer base.Close()
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "gateway-ok")
	})
	mgr := newImplantListenerManager(handler, base, slog.Default())

	if err := mgr.EnsureURL("http://" + base.Addr().String()); err != nil {
		t.Fatalf("base-covered listener: %v", err)
	}
	mgr.mu.Lock()
	baseServers := len(mgr.servers)
	mgr.mu.Unlock()
	if baseServers != 0 {
		t.Fatalf("listener covered by base addr created %d extra servers", baseServers)
	}

	tmp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := tmp.Addr().String()
	_ = tmp.Close()
	if err := mgr.EnsureURL("http://" + addr); err != nil {
		t.Fatalf("ensure dynamic listener %s: %v", addr, err)
	}
	if err := mgr.EnsureURL("http://" + addr); err != nil {
		t.Fatalf("idempotent ensure: %v", err)
	}
	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Get("http://" + addr + "/health")
	if err != nil {
		t.Fatalf("GET dynamic listener: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "gateway-ok" {
		t.Fatalf("dynamic listener response status=%d body=%q", resp.StatusCode, body)
	}

	if err := mgr.Shutdown(context.Background()); err != nil {
		t.Fatalf("shutdown: %v", err)
	}
	if resp, err := client.Get("http://" + addr + "/health"); err == nil {
		resp.Body.Close()
		t.Fatal("dynamic listener still reachable after shutdown")
	}
}

func TestListenerHTTPBindAddressNormalization(t *testing.T) {
	addr, host, port, skip, err := listenerHTTPBindAddress("http://localhost:18080")
	if err != nil || skip || addr != "127.0.0.1:18080" || host != "127.0.0.1" || port != "18080" {
		t.Fatalf("localhost bind = %q host=%q port=%q skip=%v err=%v", addr, host, port, skip, err)
	}
	if _, _, _, skip, err := listenerHTTPBindAddress("https://example.test:443"); err != nil || !skip {
		t.Fatalf("https should be skipped: skip=%v err=%v", skip, err)
	}
	if _, _, _, skip, err := listenerHTTPBindAddress("pipe://cs-demo"); err != nil || !skip {
		t.Fatalf("pipe should be skipped: skip=%v err=%v", skip, err)
	}
	for _, raw := range []string{"ws://127.0.0.1:18081", "doh+http://127.0.0.1:18082"} {
		if _, _, _, skip, err := listenerHTTPBindAddress(raw); err != nil || skip {
			t.Fatalf("%s should bind the HTTP gateway handler: skip=%v err=%v", raw, skip, err)
		}
	}
	if addr, _, _, skip, err := listenerTCPBindAddress("tcp://127.0.0.1:17447"); err != nil || skip || addr != "127.0.0.1:17447" {
		t.Fatalf("tcp bind = %q skip=%v err=%v", addr, skip, err)
	}
	if _, _, _, _, err := listenerHTTPBindAddress("http://127.0.0.1:0"); err == nil {
		t.Fatal("port 0 listener URL should be rejected")
	}

	wildcard, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	defer wildcard.Close()
	_, wildcardPort, _ := net.SplitHostPort(wildcard.Addr().String())
	mgr := newImplantListenerManager(http.NotFoundHandler(), wildcard, slog.Default())
	if !mgr.baseCovers("127.0.0.1", wildcardPort) {
		t.Fatalf("wildcard base should cover loopback port %s", wildcardPort)
	}
	if strings.TrimSpace(mgr.baseAddr) == "" {
		t.Fatal("base addr not recorded")
	}
}

func TestImplantListenerManagerReleaseURLAllowsRebind(t *testing.T) {
	base, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer base.Close()
	mgr := newImplantListenerManager(http.NotFoundHandler(), base, slog.Default())
	// Releasing the bootstrap port or an unknown URL is a no-op.
	mgr.ReleaseURL("http://" + base.Addr().String())
	mgr.ReleaseURL("http://127.0.0.1:1")
	if err := mgr.EnsureURL("http://" + base.Addr().String()); err != nil {
		t.Fatalf("base-covered listener after release no-op: %v", err)
	}

	tmp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := tmp.Addr().String()
	_ = tmp.Close()
	url := "http://" + addr
	if err := mgr.EnsureURL(url); err != nil {
		t.Fatalf("ensure dynamic listener: %v", err)
	}
	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Get("http://" + addr + "/")
	if err != nil {
		t.Fatalf("GET dynamic listener: %v", err)
	}
	resp.Body.Close()
	mgr.ReleaseURL(url)
	if resp, err := client.Get("http://" + addr + "/"); err == nil {
		resp.Body.Close()
		t.Fatalf("dynamic listener %s still reachable after ReleaseURL", addr)
	}
	mgr.ReleaseURL(url) // idempotent
	if err := mgr.EnsureURL(url); err != nil {
		t.Fatalf("rebind after release: %v", err)
	}
	resp, err = client.Get("http://" + addr + "/")
	if err != nil {
		t.Fatalf("GET rebound listener: %v", err)
	}
	resp.Body.Close()
	if err := mgr.Shutdown(context.Background()); err != nil {
		t.Fatalf("shutdown: %v", err)
	}
}

func acceptAndCloseTCP(_ context.Context, ln net.Listener) error {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return nil
		}
		_ = conn.Close()
	}
}

func waitDialRefused(addr string) bool {
	deadline := time.Now().Add(2 * time.Second)
	for {
		conn, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if err != nil {
			return true
		}
		_ = conn.Close()
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func TestImplantListenerManagerBindsWSAndDoHHTTP(t *testing.T) {
	base, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer base.Close()
	mgr := newImplantListenerManager(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "gateway-ok")
	}), base, slog.Default())
	t.Cleanup(func() { _ = mgr.Shutdown(context.Background()) })
	client := &http.Client{Timeout: 2 * time.Second}
	for _, scheme := range []string{"ws", "doh+http"} {
		tmp, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := tmp.Addr().String()
		_ = tmp.Close()
		rawURL := scheme + "://" + addr
		if err := mgr.EnsureURL(rawURL); err != nil {
			t.Fatalf("EnsureURL(%s): %v", rawURL, err)
		}
		resp, err := client.Get("http://" + addr + "/health")
		if err != nil {
			t.Fatalf("GET %s listener: %v", scheme, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if string(body) != "gateway-ok" {
			t.Fatalf("%s listener body=%q", scheme, body)
		}
		mgr.ReleaseURL(rawURL)
		if resp, err := client.Get("http://" + addr + "/health"); err == nil {
			resp.Body.Close()
			t.Fatalf("%s listener still reachable after release", scheme)
		}
	}
}

func echoTestDNSUDP(ctx context.Context, pc net.PacketConn) error {
	buf := make([]byte, 2048)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			return nil
		}
		if n > 0 {
			_, _ = pc.WriteTo(buf[:n], addr)
		}
	}
}

func echoTestDNSTCP(ctx context.Context, ln net.Listener) error {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return nil
		}
		go func(conn net.Conn) {
			defer conn.Close()
			buf := make([]byte, 2048)
			for {
				n, err := conn.Read(buf)
				if err != nil {
					return
				}
				if _, err := conn.Write(buf[:n]); err != nil {
					return
				}
			}
		}(conn)
	}
}

func TestImplantListenerManagerBindsDynamicDNSScheme(t *testing.T) {
	base, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer base.Close()
	mgr := newImplantListenerManager(http.NotFoundHandler(), base, slog.Default())
	mgr.SetDNSCarrier(echoTestDNSUDP, echoTestDNSTCP, nil, nil)
	t.Cleanup(func() { _ = mgr.Shutdown(context.Background()) })
	addr := freeLoopbackAddr(t)
	rawURL := "dns://" + addr + "/t.example.test"
	if err := mgr.EnsureURL(rawURL); err != nil {
		t.Fatalf("EnsureURL(%s): %v", rawURL, err)
	}
	if err := mgr.EnsureURL(rawURL); err != nil {
		t.Fatalf("idempotent EnsureURL: %v", err)
	}
	udpConn, err := net.DialTimeout("udp", addr, time.Second)
	if err != nil {
		t.Fatalf("dial dynamic dns udp: %v", err)
	}
	_ = udpConn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := udpConn.Write([]byte("ping-udp")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	n, err := udpConn.Read(buf)
	if err != nil || string(buf[:n]) != "ping-udp" {
		t.Fatalf("dns udp echo = %q, %v", buf[:n], err)
	}
	_ = udpConn.Close()
	tcpConn, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatalf("dial dynamic dns tcp: %v", err)
	}
	_ = tcpConn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := tcpConn.Write([]byte("ping-tcp")); err != nil {
		t.Fatal(err)
	}
	n, err = tcpConn.Read(buf)
	if err != nil || string(buf[:n]) != "ping-tcp" {
		t.Fatalf("dns tcp echo = %q, %v", buf[:n], err)
	}
	_ = tcpConn.Close()

	mgr.ReleaseURL(rawURL)
	if !waitDialRefused(addr) {
		t.Fatalf("dns tcp listener %s still reachable after release", addr)
	}
	udpBind, err := net.ListenPacket("udp", addr)
	if err != nil {
		t.Fatalf("udp port %s not released: %v", addr, err)
	}
	_ = udpBind.Close()
	if err := mgr.EnsureURL(rawURL); err != nil {
		t.Fatalf("rebind dns listener: %v", err)
	}

	// Bootstrap --implant-dns-addr sockets are reused and never closed by release.
	baseTCP, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer baseTCP.Close()
	baseUDP, err := net.ListenPacket("udp", baseTCP.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer baseUDP.Close()
	mgr2 := newImplantListenerManager(http.NotFoundHandler(), base, slog.Default())
	mgr2.SetDNSCarrier(echoTestDNSUDP, echoTestDNSTCP, baseUDP, baseTCP)
	if err := mgr2.EnsureURL("dns://" + baseTCP.Addr().String()); err != nil {
		t.Fatalf("EnsureURL on base dns: %v", err)
	}
	mgr2.mu.Lock()
	nDNS := len(mgr2.dnsServers)
	mgr2.mu.Unlock()
	if nDNS != 0 {
		t.Fatalf("base-covered dns listener created %d dynamic servers", nDNS)
	}
	mgr2.ReleaseURL("dns://" + baseTCP.Addr().String())
	conn, err := net.DialTimeout("tcp", baseTCP.Addr().String(), time.Second)
	if err != nil {
		t.Fatalf("base dns tcp socket closed by ReleaseURL: %v", err)
	}
	_ = conn.Close()
}

func TestImplantListenerManagerBindsDynamicTCPScheme(t *testing.T) {
	base, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer base.Close()
	mgr := newImplantListenerManager(http.NotFoundHandler(), base, slog.Default())
	mgr.SetTCPCarrier(acceptAndCloseTCP, nil)
	t.Cleanup(func() { _ = mgr.Shutdown(context.Background()) })

	tmp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := tmp.Addr().String()
	_ = tmp.Close()
	rawURL := "tcp://" + addr
	if err := mgr.EnsureURL(rawURL); err != nil {
		t.Fatalf("EnsureURL(%s): %v", rawURL, err)
	}
	conn, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatalf("dial dynamic tcp listener: %v", err)
	}
	_ = conn.Close()
	mgr.ReleaseURL(rawURL)
	if !waitDialRefused(addr) {
		t.Fatalf("tcp listener %s still reachable after release", addr)
	}
	if err := mgr.EnsureURL(rawURL); err != nil {
		t.Fatalf("rebind tcp listener: %v", err)
	}
	conn, err = net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatalf("dial rebound tcp listener: %v", err)
	}
	_ = conn.Close()

	// A tcp:// URL on the bootstrap --implant-tcp-addr socket reuses it and
	// releasing the listener must leave the base socket open.
	baseTCP, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer baseTCP.Close()
	mgr.SetTCPCarrier(acceptAndCloseTCP, baseTCP)
	if err := mgr.EnsureURL("tcp://" + baseTCP.Addr().String()); err != nil {
		t.Fatalf("EnsureURL on base tcp: %v", err)
	}
	mgr.ReleaseURL("tcp://" + baseTCP.Addr().String())
	conn, err = net.DialTimeout("tcp", baseTCP.Addr().String(), time.Second)
	if err != nil {
		t.Fatalf("base tcp socket closed by ReleaseURL: %v", err)
	}
	_ = conn.Close()
}

func TestImplantListenerManagerEnsureExistingRestoresCarrierKinds(t *testing.T) {
	env := newWebTestEnv(t)
	ctx := context.Background()
	wsAddr, dohAddr, tcpAddr := freeLoopbackAddr(t), freeLoopbackAddr(t), freeLoopbackAddr(t)
	now := time.Now().UTC().UnixMilli()
	err := env.app.store.Write(ctx, func(tx *sql.Tx) error {
		for _, row := range []struct{ id, kind, url string }{
			{"l-ws", "WS", "ws://" + wsAddr},
			{"l-doh", "DOH+HTTP", "doh+http://" + dohAddr},
			{"l-tcp", "TCP", "tcp://" + tcpAddr},
		} {
			if _, err := tx.ExecContext(ctx, `
INSERT INTO listeners (listener_id, name, kind, url, vrf_id, allowed_cidrs_json, status, created_at, updated_at)
VALUES (?, ?, ?, ?, 'vrf-lab', '["127.0.0.0/8"]', 'ACTIVE', ?, ?)`,
				row.id, row.id, row.kind, row.url, now, now); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	base, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer base.Close()
	mgr := newImplantListenerManager(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "gateway-ok")
	}), base, slog.Default())
	mgr.SetTCPCarrier(acceptAndCloseTCP, nil)
	t.Cleanup(func() { _ = mgr.Shutdown(context.Background()) })
	if err := mgr.EnsureExisting(ctx, env.app.store); err != nil {
		t.Fatalf("EnsureExisting: %v", err)
	}
	client := &http.Client{Timeout: 2 * time.Second}
	for _, addr := range []string{wsAddr, dohAddr} {
		resp, err := client.Get("http://" + addr + "/health")
		if err != nil {
			t.Fatalf("restored listener %s unreachable: %v", addr, err)
		}
		resp.Body.Close()
	}
	conn, err := net.DialTimeout("tcp", tcpAddr, time.Second)
	if err != nil {
		t.Fatalf("restored tcp listener %s unreachable: %v", tcpAddr, err)
	}
	_ = conn.Close()
}
