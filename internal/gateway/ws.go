package gateway

import (
	"bufio"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	wsGUID         = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	wsIdleTimeout  = 2 * time.Minute
	wsWriteTimeout = 15 * time.Second
	wsCloseTimeout = 5 * time.Second
)

// handleWS upgrades an HTTP/1.1 request to RFC6455 WebSocket and routes each
// binary/text message either to processHandshake or processPoll. A message is
// classified as handshake when action == "handshake" or when the first frame's
// payload is a HandshakeMessage path marker (`\x01hs:`), otherwise poll.
//
// To stay 100% wire-compatible with the Noise_IK / SealedEnvelope protocol and
// require zero external dependencies, clients speak standard RFC6455 binary
// frames carrying a 1-byte action prefix:
//   - 0x01 + HandshakeMessage bytes  -> processHandshake
//   - 0x02 + SealedEnvelope bytes    -> processPoll
//
// Responses carry a 1-byte status prefix followed by the raw protobuf payload:
//   - 0x00 + payload                 -> status 200 OK
//   - 0x01 + uint16 BE status + msg  -> gateway rejection
func (g *Gateway) handleWS(w http.ResponseWriter, r *http.Request) {
	// Edge backhaul frames arrive as POST requests marked with
	// X-CS-Backhaul-WS (plus X-CS-WS-Action when the edge already parsed the
	// binary action prefix). They are decoded in-band rather than upgraded.
	backhaul := strings.TrimSpace(r.Header.Get("X-CS-Backhaul-WS")) == "1" ||
		strings.TrimSpace(r.Header.Get("X-CS-WS-Action")) != ""
	if backhaul && r.Method == http.MethodPost {
		g.serveBackhaulWSHTTP(w, r)
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !headerContainsToken(r.Header, "Connection", "upgrade") ||
		!strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "websocket") {
		http.Error(w, "websocket upgrade required", http.StatusBadRequest)
		return
	}
	key := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key"))
	if key == "" {
		http.Error(w, "missing Sec-WebSocket-Key", http.StatusBadRequest)
		return
	}
	if strings.TrimSpace(r.Header.Get("Sec-WebSocket-Version")) != "13" {
		w.Header().Set("Sec-WebSocket-Version", "13")
		http.Error(w, "unsupported websocket version", http.StatusUpgradeRequired)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		// Backhaul-forwarded WS frames arrive on an httptest.ResponseRecorder
		// (no Hijacker). Decode the single frame action in-band so edge nodes
		// can carry WS payloads over the gRPC backhaul.
		g.serveBackhaulWSHTTP(w, r)
		return
	}
	conn, rw, err := hj.Hijack()
	if err != nil {
		return
	}
	defer conn.Close()

	accept := computeWSAccept(key)
	_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\n")
	_, _ = rw.WriteString("Upgrade: websocket\r\n")
	_, _ = rw.WriteString("Connection: Upgrade\r\n")
	_, _ = rw.WriteString("Sec-WebSocket-Accept: " + accept + "\r\n\r\n")
	if err := rw.Flush(); err != nil {
		return
	}

	sess := &wsConn{conn: conn, br: rw.Reader}
	// Enforce a bounded idle lifetime so stalled or trickle peers cannot pin
	// server goroutines indefinitely.
	_ = conn.SetReadDeadline(time.Now().Add(wsIdleTimeout))
	_ = conn.SetWriteDeadline(time.Now().Add(wsWriteTimeout))
	for {
		opcode, payload, err := sess.readMessage()
		if err != nil {
			if errors.Is(err, errWSClose) {
				_ = conn.SetWriteDeadline(time.Now().Add(wsCloseTimeout))
				_ = sess.writeFrame(0x8, nil)
			}
			return
		}
		_ = conn.SetReadDeadline(time.Now().Add(wsIdleTimeout))
		if opcode == 0x8 {
			_ = conn.SetWriteDeadline(time.Now().Add(wsCloseTimeout))
			_ = sess.writeFrame(0x8, nil)
			return
		}
		if opcode == 0x9 {
			_ = conn.SetWriteDeadline(time.Now().Add(wsWriteTimeout))
			_ = sess.writeFrame(0xA, payload)
			continue
		}
		if opcode != 0x1 && opcode != 0x2 {
			continue
		}
		if len(payload) == 0 {
			continue
		}
		action := payload[0]
		msgBody := payload[1:]
		var out []byte
		var status int
		var errMsg string
		switch action {
		case 1:
			out, status, errMsg = g.processHandshake(r.Context(), msgBody)
		case 2:
			transportID := r.Header.Get(transportHeader)
			if transportID == "" && len(msgBody) >= 2 {
				tLen := int(binary.BigEndian.Uint16(msgBody[:2]))
				if tLen > 0 && len(msgBody) >= 2+tLen {
					transportID = string(msgBody[2 : 2+tLen])
					msgBody = msgBody[2+tLen:]
				}
			}
			if transportID == "" {
				status, errMsg = http.StatusUnauthorized, "missing transport"
			} else {
				out, status, errMsg = g.processPoll(r.Context(), transportID, msgBody)
			}
		default:
			status, errMsg = http.StatusBadRequest, "unknown ws action"
		}
		var resp []byte
		if status == http.StatusOK {
			resp = make([]byte, 1+len(out))
			resp[0] = 0
			copy(resp[1:], out)
		} else {
			msgBytes := []byte(errMsg)
			if len(msgBytes) > 2048 {
				msgBytes = msgBytes[:2048]
			}
			resp = make([]byte, 3+len(msgBytes))
			resp[0] = 1
			binary.BigEndian.PutUint16(resp[1:3], uint16(status))
			copy(resp[3:], msgBytes)
		}
		_ = conn.SetWriteDeadline(time.Now().Add(wsWriteTimeout))
		if err := sess.writeFrame(0x2, resp); err != nil {
			return
		}
	}
}

func (g *Gateway) serveBackhaulWSHTTP(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	if err != nil {
		http.Error(w, "body too large", http.StatusRequestEntityTooLarge)
		return
	}
	action := strings.TrimSpace(r.Header.Get("X-CS-WS-Action"))
	transportID := r.Header.Get(transportHeader)
	if len(body) > 0 {
		if action == "" {
			switch body[0] {
			case 1:
				action = "handshake"
				body = body[1:]
			case 2:
				action = "poll"
				body = body[1:]
			}
		}
	}
	if action == "poll" && transportID == "" && len(body) >= 2 {
		tLen := int(binary.BigEndian.Uint16(body[:2]))
		if tLen > 0 && len(body) >= 2+tLen {
			transportID = string(body[2 : 2+tLen])
			body = body[2+tLen:]
		}
	}
	var out []byte
	var status int
	var msg string
	switch strings.ToLower(action) {
	case "handshake", "1":
		out, status, msg = g.processHandshake(r.Context(), body)
	case "poll", "2":
		if transportID == "" {
			status, msg = http.StatusUnauthorized, "missing transport"
		} else {
			out, status, msg = g.processPoll(r.Context(), transportID, body)
		}
	default:
		status, msg = http.StatusBadRequest, "unknown ws action"
	}
	if status == http.StatusOK {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(out)
		return
	}
	http.Error(w, msg, status)
}

func computeWSAccept(key string) string {
	h := sha1.New()
	_, _ = io.WriteString(h, key+wsGUID)
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

func headerContainsToken(h http.Header, name, token string) bool {
	for _, v := range h.Values(name) {
		for _, part := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(part), token) {
				return true
			}
		}
	}
	return false
}

var errWSClose = errors.New("websocket closed")

type wsConn struct {
	conn net.Conn
	br   *bufio.Reader
	wmu  sync.Mutex
}

func (c *wsConn) readMessage() (byte, []byte, error) {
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
		if !masked {
			// RFC6455 section 5.1: client-to-server frames MUST be masked.
			return 0, nil, errors.New("ws client frame must be masked")
		}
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
		if length > maxBodyBytes || uint64(len(assembled))+length > maxBodyBytes {
			return 0, nil, errors.New("ws message too large")
		}
		var mask [4]byte
		if _, err := io.ReadFull(c.br, mask[:]); err != nil {
			return 0, nil, err
		}
		data := make([]byte, length)
		if _, err := io.ReadFull(c.br, data); err != nil {
			return 0, nil, err
		}
		for i := range data {
			data[i] ^= mask[i%4]
		}
		if opcode >= 0x8 {
			return opcode, data, nil
		}
		if opcode == 0x0 && msgOpcode == 0 {
			return 0, nil, errors.New("ws unexpected continuation frame")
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

func (c *wsConn) writeFrame(opcode byte, payload []byte) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	var hdr []byte
	hdr = append(hdr, 0x80|(opcode&0x0F))
	n := len(payload)
	switch {
	case n < 126:
		hdr = append(hdr, byte(n))
	case n <= 0xFFFF:
		hdr = append(hdr, 126, byte(n>>8), byte(n))
	default:
		var ext [8]byte
		binary.BigEndian.PutUint64(ext[:], uint64(n))
		hdr = append(hdr, 127)
		hdr = append(hdr, ext[:]...)
	}
	if _, err := c.conn.Write(hdr); err != nil {
		return err
	}
	if n > 0 {
		if _, err := c.conn.Write(payload); err != nil {
			return err
		}
	}
	return nil
}
