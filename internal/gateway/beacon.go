package gateway

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/cyberstrike/cyberstrike/internal/shaping"
)

type beaconProfile struct {
	spec       shaping.Profile
	listenerID string
	version    uint32
	gateKey    []byte
}

// matchBeaconProfile finds an active listener shaping profile whose path,
// method and host match the request and whose L1 gate token verifies. It
// powers direct beacon-level shaping without an edge gateway.
func (g *Gateway) matchBeaconProfile(r *http.Request, method string) *beaconProfile {
	if g == nil || g.store == nil || g.store.DB() == nil {
		return nil
	}
	rows, err := g.store.DB().QueryContext(r.Context(), `
SELECT p.listener_id, p.version, p.spec_json, l.edge_gate_key
FROM shaping_profiles p JOIN listeners l ON l.listener_id = p.listener_id
WHERE p.active = 1 AND l.status = 'ACTIVE'
ORDER BY p.listener_id, p.version DESC`)
	if err != nil {
		return nil
	}
	defer rows.Close()
	now := time.Now().UTC()
	if g.now != nil {
		now = g.now()
	}
	for rows.Next() {
		var listenerID, specJSON string
		var version uint32
		var gateKey []byte
		if err := rows.Scan(&listenerID, &version, &specJSON, &gateKey); err != nil {
			continue
		}
		if len(gateKey) != 32 {
			continue
		}
		spec, err := shaping.Parse([]byte(specJSON))
		if err != nil {
			continue
		}
		if !spec.HostAllowed(r.Host) || !spec.MethodAllowed(method) || !spec.PathAllowed(r.URL.Path) {
			continue
		}
		token := shaping.GateTokenFromRequest(spec, r.Header, r.URL.Query(), r.URL.RawQuery)
		if _, ok := shaping.VerifyGateToken(spec, gateKey, listenerID, version, token, now); !ok {
			continue
		}
		return &beaconProfile{spec: spec, listenerID: listenerID, version: version, gateKey: append([]byte(nil), gateKey...)}
	}
	return nil
}

// handleBeaconHTTP decodes one direct beacon-shaped HTTP request, executes its
// handshake or poll (selected by the X-CS-Transport header) and shapes the reply.
func (g *Gateway) handleBeaconHTTP(w http.ResponseWriter, r *http.Request) {
	profile := g.matchBeaconProfile(r, r.Method)
	if profile == nil {
		http.NotFound(w, r)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 2*maxBodyBytes+64<<10))
	if err != nil {
		http.Error(w, "body too large", http.StatusRequestEntityTooLarge)
		return
	}
	payload, err := shaping.DecodeRequest(profile.spec, r.Header, r.URL.RawQuery, body)
	if err != nil {
		http.Error(w, "bad shaped request", http.StatusBadRequest)
		return
	}
	transportID := strings.TrimSpace(r.Header.Get(transportHeader))
	var out []byte
	var status int
	var msg string
	if transportID != "" {
		out, status, msg = g.processPoll(r.Context(), transportID, payload)
	} else {
		out, status, msg = g.processHandshake(r.Context(), payload)
	}
	if status != http.StatusOK {
		http.Error(w, msg, status)
		return
	}
	respStatus, headers, respBody, err := shaping.EncodeResponse(profile.spec, out, time.Now().UTC())
	if err != nil {
		http.Error(w, "response shaping failed", http.StatusInternalServerError)
		return
	}
	if respStatus == 0 {
		respStatus = http.StatusOK
	}
	for k, v := range headers {
		w.Header().Set(k, v)
	}
	w.WriteHeader(respStatus)
	_, _ = w.Write(respBody)
}

func isWebSocketUpgradeRequest(r *http.Request) bool {
	return headerContainsToken(r.Header, "Connection", "upgrade") &&
		strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "websocket")
}

// handleBeaconWS accepts a direct beacon-shaped RFC6455 session on a public
// shaping profile path (GET). Every binary message is a shaped JSON envelope
// carrying an action frame; replies are shaped back the same way.
func (g *Gateway) handleBeaconWS(w http.ResponseWriter, r *http.Request) {
	profile := g.matchBeaconProfile(r, http.MethodGet)
	if profile == nil {
		http.NotFound(w, r)
		return
	}
	if strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key")) == "" ||
		strings.TrimSpace(r.Header.Get("Sec-WebSocket-Version")) != "13" {
		http.Error(w, "websocket upgrade required", http.StatusBadRequest)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "websocket unsupported", http.StatusInternalServerError)
		return
	}
	conn, rw, err := hj.Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	accept := computeWSAccept(strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key")))
	_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\n")
	_, _ = rw.WriteString("Upgrade: websocket\r\n")
	_, _ = rw.WriteString("Connection: Upgrade\r\n")
	_, _ = rw.WriteString("Sec-WebSocket-Accept: " + accept + "\r\n\r\n")
	if err := rw.Flush(); err != nil {
		return
	}
	sess := &wsConn{conn: conn, br: rw.Reader}
	_ = conn.SetReadDeadline(time.Now().Add(wsIdleTimeout))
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
		switch opcode {
		case 0x8:
			_ = conn.SetWriteDeadline(time.Now().Add(wsCloseTimeout))
			_ = sess.writeFrame(0x8, nil)
			return
		case 0x9:
			_ = conn.SetWriteDeadline(time.Now().Add(wsWriteTimeout))
			_ = sess.writeFrame(0xA, payload)
			continue
		case 0x1, 0x2:
		default:
			continue
		}
		if len(payload) == 0 {
			continue
		}
		frame, err := shaping.DecodeRequestPayload(profile.spec, payload)
		if err != nil {
			return
		}
		reply := g.processActionFrame(r.Context(), frame)
		_, _, respBody, err := shaping.EncodeResponse(profile.spec, reply, time.Now().UTC())
		if err != nil {
			return
		}
		_ = conn.SetWriteDeadline(time.Now().Add(wsWriteTimeout))
		if err := sess.writeFrame(0x2, respBody); err != nil {
			return
		}
	}
}
