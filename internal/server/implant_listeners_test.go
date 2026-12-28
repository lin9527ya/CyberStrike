package server

import (
	"context"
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
