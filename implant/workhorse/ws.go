package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

var errWSClosed = errors.New("implant: websocket closed")

type wsClient struct {
	conn net.Conn
	br   *bufio.Reader
	wmu  sync.Mutex
}

// wsDial upgrades an http(s) URL to a client WebSocket connection (RFC6455).
// Like the HTTP carrier, outer TLS uses InsecureSkipVerify because L2 Noise_IK
// is the real authentication boundary.
func wsDial(ctx context.Context, rawURL string, header map[string]string) (*wsClient, int, error) {
	return wsDialWithDialer(ctx, rawURL, header, defaultDialContext)
}

func wsDialWithDialer(ctx context.Context, rawURL string, header map[string]string, dial dialContextFunc, tlsOpts ...*tls.Config) (*wsClient, int, error) {
	if dial == nil {
		dial = defaultDialContext
	}
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return nil, 0, fmt.Errorf("ws dial parse: %w", err)
	}
	useTLS := false
	switch strings.ToLower(u.Scheme) {
	case "ws", "http":
	case "wss", "https":
		useTLS = true
	default:
		return nil, 0, fmt.Errorf("ws dial unsupported scheme %q", u.Scheme)
	}
	host := u.Host
	if host == "" {
		return nil, 0, errors.New("ws dial missing host")
	}
	origHost := host
	if !strings.Contains(host, ":") {
		if useTLS {
			host += ":443"
		} else {
			host += ":80"
		}
	}
	conn, err := dial(ctx, "tcp", host)
	if err != nil {
		return nil, 0, err
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else {
		_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	}
	if useTLS {
		tlsCfg := &tls.Config{InsecureSkipVerify: true, ServerName: u.Hostname()}
		if len(tlsOpts) > 0 && tlsOpts[0] != nil {
			tlsCfg = tlsOpts[0].Clone()
			if tlsCfg.ServerName == "" {
				tlsCfg.ServerName = u.Hostname()
			}
			tlsCfg.InsecureSkipVerify = true
		}
		tlsConn := tls.Client(conn, tlsCfg)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, 0, fmt.Errorf("ws tls handshake: %w", err)
		}
		conn = tlsConn
	}
	keyBytes := make([]byte, 16)
	if _, err := rand.Read(keyBytes); err != nil {
		_ = conn.Close()
		return nil, 0, err
	}
	wsKey := base64.StdEncoding.EncodeToString(keyBytes)
	h := sha1.New()
	_, _ = io.WriteString(h, wsKey+wsGUID)
	expectedAccept := base64.StdEncoding.EncodeToString(h.Sum(nil))

	path := u.RequestURI()
	if path == "" {
		path = "/"
	}
	requestHost := origHost
	for k, v := range header {
		if strings.EqualFold(k, "Host") && strings.TrimSpace(v) != "" {
			requestHost = strings.TrimSpace(v)
		}
	}
	var reqBuf strings.Builder
	fmt.Fprintf(&reqBuf, "GET %s HTTP/1.1\r\n", path)
	fmt.Fprintf(&reqBuf, "Host: %s\r\n", requestHost)
	reqBuf.WriteString("Upgrade: websocket\r\n")
	reqBuf.WriteString("Connection: Upgrade\r\n")
	fmt.Fprintf(&reqBuf, "Sec-WebSocket-Key: %s\r\n", wsKey)
	reqBuf.WriteString("Sec-WebSocket-Version: 13\r\n")
	for k, v := range header {
		if strings.EqualFold(k, "Host") {
			continue
		}
		fmt.Fprintf(&reqBuf, "%s: %s\r\n", k, v)
	}
	reqBuf.WriteString("\r\n")
	if _, err := conn.Write([]byte(reqBuf.String())); err != nil {
		_ = conn.Close()
		return nil, 0, fmt.Errorf("ws upgrade write: %w", err)
	}
	br := bufio.NewReader(conn)
	reqForParse, _ := http.NewRequest(http.MethodGet, rawURL, nil)
	resp, err := http.ReadResponse(br, reqForParse)
	if err != nil {
		_ = conn.Close()
		return nil, 0, fmt.Errorf("ws upgrade read: %w", err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		_ = conn.Close()
		return nil, resp.StatusCode, fmt.Errorf("ws upgrade rejected: status %d", resp.StatusCode)
	}
	if !strings.EqualFold(strings.TrimSpace(resp.Header.Get("Sec-WebSocket-Accept")), expectedAccept) {
		_ = conn.Close()
		return nil, resp.StatusCode, errors.New("ws upgrade accept mismatch")
	}
	_ = conn.SetDeadline(time.Time{})
	return &wsClient{conn: conn, br: br}, 0, nil
}

func (c *wsClient) close() {
	if c == nil || c.conn == nil {
		return
	}
	_ = c.writeFrame(0x8, nil)
	_ = c.conn.Close()
}

func (c *wsClient) writeFrame(opcode byte, payload []byte) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	var hdr []byte
	hdr = append(hdr, 0x80|(opcode&0x0F))
	n := len(payload)
	switch {
	case n < 126:
		hdr = append(hdr, byte(n)|0x80)
	case n <= 0xFFFF:
		hdr = append(hdr, 126|0x80, byte(n>>8), byte(n))
	default:
		var ext [8]byte
		binary.BigEndian.PutUint64(ext[:], uint64(n))
		hdr = append(hdr, 127|0x80)
		hdr = append(hdr, ext[:]...)
	}
	var mask [4]byte
	if _, err := rand.Read(mask[:]); err != nil {
		return err
	}
	hdr = append(hdr, mask[:]...)
	masked := make([]byte, n)
	for i := range payload {
		masked[i] = payload[i] ^ mask[i%4]
	}
	if _, err := c.conn.Write(hdr); err != nil {
		return err
	}
	if n > 0 {
		if _, err := c.conn.Write(masked); err != nil {
			return err
		}
	}
	return nil
}

func (c *wsClient) readMessage() (byte, []byte, error) {
	var msgOpcode byte
	var assembled []byte
	for {
		hdr := make([]byte, 2)
		if _, err := io.ReadFull(c.br, hdr); err != nil {
			return 0, nil, err
		}
		fin := hdr[0]&0x80 != 0
		opcode := hdr[0] & 0x0F
		masked := hdr[1]&0x80 != 0
		length := uint64(hdr[1] & 0x7F)
		switch length {
		case 126:
			ext := make([]byte, 2)
			if _, err := io.ReadFull(c.br, ext); err != nil {
				return 0, nil, err
			}
			length = uint64(binary.BigEndian.Uint16(ext))
		case 127:
			ext := make([]byte, 8)
			if _, err := io.ReadFull(c.br, ext); err != nil {
				return 0, nil, err
			}
			length = binary.BigEndian.Uint64(ext)
		}
		if length > 8<<20 {
			return 0, nil, errors.New("ws frame too large")
		}
		var mask [4]byte
		if masked {
			if _, err := io.ReadFull(c.br, mask[:]); err != nil {
				return 0, nil, err
			}
		}
		data := make([]byte, length)
		if _, err := io.ReadFull(c.br, data); err != nil {
			return 0, nil, err
		}
		if masked {
			for i := range data {
				data[i] ^= mask[i%4]
			}
		}
		if opcode >= 0x8 {
			return opcode, data, nil
		}
		if msgOpcode == 0 {
			msgOpcode = opcode
		}
		assembled = append(assembled, data...)
		if fin {
			return msgOpcode, assembled, nil
		}
	}
}

// exchange sends one binary WS frame and reads the matching binary reply,
// decoding the 1-byte status prefix used by the gateway /v1/ws endpoint.
func (c *wsClient) exchange(payload []byte) ([]byte, int, string, error) {
	data, err := c.exchangeRaw(payload)
	if err != nil {
		return nil, 0, "", err
	}
	return decodeWSGatewayReply(data)
}

// exchangeRaw sends one binary WS frame and returns the raw reply payload
// (still carrying the gateway status prefix). Edge-shaped carriers wrap the
// same bytes in an L1 JSON envelope, so the caller decodes that first and
// then calls decodeWSGatewayReply.
func (c *wsClient) exchangeRaw(payload []byte) ([]byte, error) {
	if err := c.writeFrame(0x2, payload); err != nil {
		return nil, err
	}
	for {
		opcode, data, err := c.readMessage()
		if err != nil {
			return nil, err
		}
		switch opcode {
		case 0x8:
			return nil, errWSClosed
		case 0x9:
			_ = c.writeFrame(0xA, data)
			continue
		case 0xA:
			continue
		case 0x1, 0x2:
			return data, nil
		}
	}
}

// decodeShapedWSGatewayReply decodes a reply from a shaped WebSocket carrier.
// Direct gateway /v1/ws replies carry the 0x00/0x01 status prefix; edge
// backhaul WS success replies carry the bare protobuf payload because
// serveBackhaulWSHTTP writes the raw upstream body. Accept both shapes.
func decodeShapedWSGatewayReply(data []byte) ([]byte, int, string, error) {
	if len(data) > 0 && data[0] != 0 && data[0] != 1 {
		return data, http.StatusOK, "", nil
	}
	return decodeWSGatewayReply(data)
}

func decodeWSGatewayReply(data []byte) ([]byte, int, string, error) {
	if len(data) == 0 {
		return nil, http.StatusOK, "", nil
	}
	if data[0] == 0 {
		return data[1:], http.StatusOK, "", nil
	}
	if data[0] == 1 && len(data) >= 3 {
		st := int(binary.BigEndian.Uint16(data[1:3]))
		return nil, st, string(data[3:]), nil
	}
	return nil, http.StatusInternalServerError, "bad ws response prefix", nil
}
