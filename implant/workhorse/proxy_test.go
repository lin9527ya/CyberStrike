package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cyberstrike/cyberstrike/internal/provision"
)

func startEchoTarget(t *testing.T) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(conn)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close(); wg.Wait() }
}

func startHTTPTarget(t *testing.T) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "proxy-ok:"+r.URL.Path)
	})}
	go func() { _ = srv.Serve(ln) }()
	return "http://" + ln.Addr().String(), func() { _ = srv.Close(); _ = ln.Close() }
}

func startConnectProxy(t *testing.T, wantUser, wantPass string) (string, *atomic.Int32, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var connects atomic.Int32
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				br := bufio.NewReader(c)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				if req.Method != http.MethodConnect {
					_, _ = io.WriteString(c, "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n")
					return
				}
				if wantUser != "" {
					want := "Basic " + base64.StdEncoding.EncodeToString([]byte(wantUser+":"+wantPass))
					if req.Header.Get("Proxy-Authorization") != want {
						_, _ = io.WriteString(c, "HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n")
						return
					}
				}
				dst, err := net.DialTimeout("tcp", req.Host, 3*time.Second)
				if err != nil {
					_, _ = io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
					return
				}
				defer dst.Close()
				connects.Add(1)
				_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
				done := make(chan struct{}, 2)
				go func() { _, _ = io.Copy(dst, br); done <- struct{}{} }()
				go func() { _, _ = io.Copy(c, dst); done <- struct{}{} }()
				<-done
			}(c)
		}
	}()
	return ln.Addr().String(), &connects, func() { _ = ln.Close(); wg.Wait() }
}

func startSOCKS5Proxy(t *testing.T, wantUser, wantPass string) (string, *atomic.Int32, *atomic.Value, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var connects atomic.Int32
	var lastTarget atomic.Value
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				var hdr [2]byte
				if _, err := io.ReadFull(c, hdr[:]); err != nil || hdr[0] != 5 {
					return
				}
				methods := make([]byte, hdr[1])
				if _, err := io.ReadFull(c, methods); err != nil {
					return
				}
				needAuth := wantUser != ""
				chosen := byte(0)
				if needAuth {
					chosen = 2
				}
				offered := false
				for _, m := range methods {
					if m == chosen {
						offered = true
					}
				}
				if !offered {
					_, _ = c.Write([]byte{5, 0xff})
					return
				}
				_, _ = c.Write([]byte{5, chosen})
				if needAuth {
					var ah [2]byte
					if _, err := io.ReadFull(c, ah[:]); err != nil || ah[0] != 1 {
						return
					}
					u := make([]byte, ah[1])
					if _, err := io.ReadFull(c, u); err != nil {
						return
					}
					var pl [1]byte
					if _, err := io.ReadFull(c, pl[:]); err != nil {
						return
					}
					p := make([]byte, pl[0])
					if _, err := io.ReadFull(c, p); err != nil {
						return
					}
					if string(u) != wantUser || string(p) != wantPass {
						_, _ = c.Write([]byte{1, 1})
						return
					}
					_, _ = c.Write([]byte{1, 0})
				}
				var req [4]byte
				if _, err := io.ReadFull(c, req[:]); err != nil || req[0] != 5 || req[1] != 1 {
					return
				}
				var host string
				switch req[3] {
				case 1:
					var ip [4]byte
					if _, err := io.ReadFull(c, ip[:]); err != nil {
						return
					}
					host = net.IP(ip[:]).String()
				case 3:
					var l [1]byte
					if _, err := io.ReadFull(c, l[:]); err != nil {
						return
					}
					name := make([]byte, l[0])
					if _, err := io.ReadFull(c, name); err != nil {
						return
					}
					host = string(name)
				case 4:
					var ip [16]byte
					if _, err := io.ReadFull(c, ip[:]); err != nil {
						return
					}
					host = net.IP(ip[:]).String()
				default:
					return
				}
				var portBytes [2]byte
				if _, err := io.ReadFull(c, portBytes[:]); err != nil {
					return
				}
				port := binary.BigEndian.Uint16(portBytes[:])
				target := net.JoinHostPort(host, fmt.Sprintf("%d", port))
				lastTarget.Store(host)
				dst, err := net.DialTimeout("tcp", target, 3*time.Second)
				if err != nil {
					_, _ = c.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
					return
				}
				defer dst.Close()
				connects.Add(1)
				_, _ = c.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0})
				done := make(chan struct{}, 2)
				go func() { _, _ = io.Copy(dst, c); done <- struct{}{} }()
				go func() { _, _ = io.Copy(c, dst); done <- struct{}{} }()
				<-done
			}(c)
		}
	}()
	return ln.Addr().String(), &connects, &lastTarget, func() { _ = ln.Close(); wg.Wait() }
}

func TestHTTPConnectProxyDialAndHTTPClient(t *testing.T) {
	targetAddr, stopEcho := startEchoTarget(t)
	defer stopEcho()
	proxyAddr, connects, stopProxy := startConnectProxy(t, "user", "pass")
	defer stopProxy()
	dial, err := newProxyDialContext("http://user:pass@" + proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := dial(ctx, "tcp", targetAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("hello-connect")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len("hello-connect"))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "hello-connect" {
		t.Fatalf("echo = %q", buf)
	}
	if connects.Load() != 1 {
		t.Fatalf("proxy connects = %d, want 1", connects.Load())
	}

	// Wrong credentials must fail at the proxy, never fall back to direct.
	badDial, err := newProxyDialContext("http://user:wrong@" + proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	if c, err := badDial(ctx, "tcp", targetAddr); err == nil {
		_ = c.Close()
		t.Fatal("wrong proxy credentials unexpectedly succeeded")
	}
}

func TestSOCKS5ProxyAuthAndDomainTarget(t *testing.T) {
	targetAddr, stopEcho := startEchoTarget(t)
	defer stopEcho()
	proxyAddr, connects, lastTarget, stopProxy := startSOCKS5Proxy(t, "suser", "spass")
	defer stopProxy()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, addr := range []string{targetAddr, strings.Replace(targetAddr, "127.0.0.1", "localhost", 1)} {
		dial, err := newProxyDialContext("socks5h://suser:spass@" + proxyAddr)
		if err != nil {
			t.Fatal(err)
		}
		conn, err := dial(ctx, "tcp", addr)
		if err != nil {
			t.Fatalf("dial %s: %v", addr, err)
		}
		_, _ = conn.Write([]byte("socks-ok"))
		buf := make([]byte, len("socks-ok"))
		if _, err := io.ReadFull(conn, buf); err != nil {
			t.Fatal(err)
		}
		_ = conn.Close()
		if string(buf) != "socks-ok" {
			t.Fatalf("echo = %q", buf)
		}
	}
	if connects.Load() != 2 {
		t.Fatalf("socks connects = %d, want 2", connects.Load())
	}
	if got, _ := lastTarget.Load().(string); got != "localhost" {
		t.Fatalf("last socks target = %q, want localhost", got)
	}
	badDial, err := newProxyDialContext("socks5://suser:bad@" + proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	if c, err := badDial(ctx, "tcp", targetAddr); err == nil {
		_ = c.Close()
		t.Fatal("wrong socks credentials unexpectedly succeeded")
	}
}

func TestImplantClientCarrierUsesProxy(t *testing.T) {
	targetURL, stopTarget := startHTTPTarget(t)
	defer stopTarget()
	proxyAddr, connects, stopProxy := startConnectProxy(t, "", "")
	defer stopProxy()
	cfg := provision.ImplantConfig{
		ListenerID: "l1", ServerURL: targetURL, ImplantUUID: "i1", KeyID: "k1",
		PrivateKey:      base64.StdEncoding.EncodeToString(make([]byte, 32)),
		ServerPublicKey: base64.StdEncoding.EncodeToString(make([]byte, 32)),
		ProxyURL:        "http://" + proxyAddr,
		SleepSec:        1, JitterPct: 10,
	}
	c, err := newImplantClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if c.cfg.ProxyURL != "" {
		t.Fatal("in-memory proxy URL with credentials should be cleared after dialer setup")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	data, status, err := c.postRaw(ctx, http.MethodGet, targetURL+"/carrier", "", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if status != http.StatusOK || string(data) != "proxy-ok:/carrier" {
		t.Fatalf("postRaw via proxy = (%q, %d, %v)", data, status, err)
	}
	if connects.Load() < 1 {
		t.Fatal("HTTP carrier did not traverse configured proxy")
	}
	// Raw TCP carrier dialing must also go through the proxy.
	conn, err := c.dialContext(ctx, "tcp", strings.TrimPrefix(targetURL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	if connects.Load() < 2 {
		t.Fatal("raw dial did not traverse configured proxy")
	}
}
