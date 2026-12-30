package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// dialContextFunc is the single outbound TCP dial primitive used by every
// carrier (HTTP/DoH/edge, WebSocket, raw TCP). With no proxy configured it
// resolves to a direct net.Dialer; with proxy_url configured it tunnels every
// destination through the HTTP CONNECT or SOCKS5 proxy.
type dialContextFunc func(ctx context.Context, network, addr string) (net.Conn, error)

func defaultDialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	d := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	return d.DialContext(ctx, network, addr)
}

// newProxyDialContext builds an outbound dialer for an HTTP(S) CONNECT or
// SOCKS5/SOCKS5H proxy URL. Credentials in the URL userinfo are only used for
// proxy authentication and are never logged.
func newProxyDialContext(raw string) (dialContextFunc, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, fmt.Errorf("implant: parse proxy_url: %w", err)
	}
	if u.Host == "" {
		return nil, errors.New("implant: proxy_url missing host")
	}
	if _, _, err := net.SplitHostPort(u.Host); err != nil {
		return nil, errors.New("implant: proxy_url host must include a port")
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
		return func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialHTTPProxy(ctx, u, addr)
		}, nil
	case "socks5", "socks5h":
		return func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialSOCKS5Proxy(ctx, u, addr)
		}, nil
	default:
		return nil, fmt.Errorf("implant: unsupported proxy scheme %q", u.Scheme)
	}
}

func dialProxyEndpoint(ctx context.Context, u *url.URL) (net.Conn, error) {
	conn, err := defaultDialContext(ctx, "tcp", u.Host)
	if err != nil {
		return nil, fmt.Errorf("implant: dial proxy %s: %w", u.Host, err)
	}
	if strings.EqualFold(u.Scheme, "https") {
		deadline, _ := handshakeDeadline(ctx)
		_ = conn.SetDeadline(deadline)
		tlsConn := tls.Client(conn, &tls.Config{InsecureSkipVerify: true, ServerName: u.Hostname()})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("implant: proxy tls handshake: %w", err)
		}
		conn = tlsConn
	}
	return conn, nil
}

func handshakeDeadline(ctx context.Context) (time.Time, bool) {
	if d, ok := ctx.Deadline(); ok {
		return d, true
	}
	return time.Now().Add(20 * time.Second), false
}

func dialHTTPProxy(ctx context.Context, proxy *url.URL, addr string) (net.Conn, error) {
	conn, err := dialProxyEndpoint(ctx, proxy)
	if err != nil {
		return nil, err
	}
	deadline, _ := handshakeDeadline(ctx)
	_ = conn.SetDeadline(deadline)
	var req strings.Builder
	fmt.Fprintf(&req, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n", addr, addr)
	if proxy.User != nil {
		user := proxy.User.Username()
		pass, _ := proxy.User.Password()
		token := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
		fmt.Fprintf(&req, "Proxy-Authorization: Basic %s\r\n", token)
	}
	req.WriteString("\r\n")
	if _, err := io.WriteString(conn, req.String()); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("implant: proxy connect write: %w", err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("implant: proxy connect response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_ = conn.Close()
		return nil, fmt.Errorf("implant: proxy connect rejected: status %d", resp.StatusCode)
	}
	_ = resp.Body.Close()
	_ = conn.SetDeadline(time.Time{})
	return &bufferedConn{Conn: conn, r: br}, nil
}

func dialSOCKS5Proxy(ctx context.Context, proxy *url.URL, addr string) (net.Conn, error) {
	conn, err := dialProxyEndpoint(ctx, proxy)
	if err != nil {
		return nil, err
	}
	deadline, _ := handshakeDeadline(ctx)
	_ = conn.SetDeadline(deadline)
	fail := func(err error) (net.Conn, error) {
		_ = conn.Close()
		return nil, err
	}
	var user, pass string
	hasAuth := false
	if proxy.User != nil {
		user = proxy.User.Username()
		pass, _ = proxy.User.Password()
		hasAuth = true
		if len(user) > 255 || len(pass) > 255 {
			return fail(errors.New("implant: socks5 credentials too long"))
		}
	}
	if hasAuth {
		if _, err := conn.Write([]byte{5, 2, 0, 2}); err != nil {
			return fail(fmt.Errorf("implant: socks5 greeting: %w", err))
		}
	} else {
		if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
			return fail(fmt.Errorf("implant: socks5 greeting: %w", err))
		}
	}
	var methodReply [2]byte
	if _, err := io.ReadFull(conn, methodReply[:]); err != nil {
		return fail(fmt.Errorf("implant: socks5 method reply: %w", err))
	}
	if methodReply[0] != 5 {
		return fail(errors.New("implant: invalid socks5 version"))
	}
	switch methodReply[1] {
	case 0:
	case 2:
		if !hasAuth {
			return fail(errors.New("implant: socks5 proxy requires authentication"))
		}
		auth := make([]byte, 0, 3+len(user)+len(pass))
		auth = append(auth, 1, byte(len(user)))
		auth = append(auth, user...)
		auth = append(auth, byte(len(pass)))
		auth = append(auth, pass...)
		if _, err := conn.Write(auth); err != nil {
			return fail(fmt.Errorf("implant: socks5 auth write: %w", err))
		}
		var authReply [2]byte
		if _, err := io.ReadFull(conn, authReply[:]); err != nil {
			return fail(fmt.Errorf("implant: socks5 auth reply: %w", err))
		}
		if authReply[1] != 0 {
			return fail(errors.New("implant: socks5 authentication rejected"))
		}
	default:
		return fail(fmt.Errorf("implant: socks5 no acceptable auth method (%d)", methodReply[1]))
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return fail(fmt.Errorf("implant: socks5 target %q: %w", addr, err))
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fail(fmt.Errorf("implant: socks5 target port %q", portStr))
	}
	req := []byte{5, 1, 0}
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			req = append(req, 1)
			req = append(req, v4...)
		} else {
			req = append(req, 4)
			req = append(req, ip.To16()...)
		}
	} else {
		if len(host) == 0 || len(host) > 255 {
			return fail(errors.New("implant: socks5 target host invalid"))
		}
		req = append(req, 3, byte(len(host)))
		req = append(req, host...)
	}
	var portBytes [2]byte
	binary.BigEndian.PutUint16(portBytes[:], uint16(port))
	req = append(req, portBytes[:]...)
	if _, err := conn.Write(req); err != nil {
		return fail(fmt.Errorf("implant: socks5 connect write: %w", err))
	}
	var head [4]byte
	if _, err := io.ReadFull(conn, head[:]); err != nil {
		return fail(fmt.Errorf("implant: socks5 connect reply: %w", err))
	}
	if head[0] != 5 || head[1] != 0 {
		return fail(fmt.Errorf("implant: socks5 connect failed: reply=%d", head[1]))
	}
	var skip int
	switch head[3] {
	case 1:
		skip = 4
	case 3:
		var l [1]byte
		if _, err := io.ReadFull(conn, l[:]); err != nil {
			return fail(fmt.Errorf("implant: socks5 reply address length: %w", err))
		}
		skip = int(l[0])
	case 4:
		skip = 16
	default:
		return fail(fmt.Errorf("implant: socks5 reply address type %d", head[3]))
	}
	if skip > 0 {
		if _, err := io.CopyN(io.Discard, conn, int64(skip)); err != nil {
			return fail(fmt.Errorf("implant: socks5 reply address: %w", err))
		}
	}
	if _, err := io.ReadFull(conn, portBytes[:]); err != nil {
		return fail(fmt.Errorf("implant: socks5 reply port: %w", err))
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

// bufferedConn preserves any bytes already buffered while reading the HTTP
// CONNECT response.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	return c.r.Read(p)
}
