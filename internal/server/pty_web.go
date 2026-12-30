package server

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/cyberstrike/cyberstrike/internal/pki"
)

func isLoopbackHost(host string) bool {
	switch strings.Trim(strings.ToLower(strings.TrimSpace(host)), "[]") {
	case "localhost", "127.0.0.1", "::1":
		return true
	default:
		return false
	}
}

func ptyOriginAllowed(r *http.Request) bool {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	if strings.EqualFold(u.Host, r.Host) {
		return true
	}
	reqHost := r.Host
	if h, _, splitErr := net.SplitHostPort(reqHost); splitErr == nil {
		reqHost = h
	}
	return isLoopbackHost(u.Hostname()) && isLoopbackHost(reqHost)
}

// ptyWebAuth authenticates a browser WebSocket request. Browsers cannot set
// Authorization on WebSocket opens, so the login token can be supplied either
// as an Authorization bearer header or as a "token.<token>" subprotocol
// alongside "cs-pty-v1". mTLS operator certificates are read from r.Context.
func (w *connectWeb) ptyWebAuth(r *http.Request) (context.Context, error) {
	if principal, ok := controlPrincipalFromContext(r.Context()); ok {
		if principal.Role != pki.RoleOperator {
			return r.Context(), status.Errorf(codes.PermissionDenied, "role %q is not permitted to open PTY", principal.Role)
		}
		return r.Context(), nil
	}
	if w.app == nil || w.app.tokens == nil {
		return r.Context(), status.Error(codes.Unauthenticated, "operator authentication unavailable")
	}
	token := requestBearerToken(r)
	if token == "" {
		for _, raw := range strings.Split(r.Header.Get("Sec-WebSocket-Protocol"), ",") {
			proto := strings.TrimSpace(raw)
			if strings.HasPrefix(proto, "token.") {
				token = strings.TrimPrefix(proto, "token.")
				break
			}
		}
	}
	if token == "" {
		return r.Context(), status.Error(codes.Unauthenticated, "missing operator token")
	}
	tp, ok := w.app.tokens.ValidatePrincipal(token)
	if !ok {
		return r.Context(), status.Error(codes.Unauthenticated, "invalid or expired operator token")
	}
	if !controlAccountMethodAllowed(tp.Role, "Pty") {
		return r.Context(), status.Errorf(codes.PermissionDenied, "account role %q is not permitted to open PTY", tp.Role)
	}
	ctx := metadata.NewIncomingContext(r.Context(), metadata.Pairs("authorization", "Bearer "+token))
	return ctx, nil
}

func queryUint32(q url.Values, key string) uint32 {
	n, err := strconv.ParseUint(strings.TrimSpace(q.Get(key)), 10, 32)
	if err != nil {
		return 0
	}
	return uint32(n)
}

type ptyWSControl struct {
	Type  string `json:"type"`
	Cols  uint32 `json:"cols"`
	Rows  uint32 `json:"rows"`
	Reset bool   `json:"reset"`
}

type ptyWSInbound struct {
	data  []byte
	ctl   ptyWSControl
	isCtl bool
	err   error
}

// handleWebPty bridges a browser xterm.js terminal to the same human-only PTY
// stream used by the gRPC Pty RPC. Output travels as WebSocket binary frames
// (raw PTY bytes), input as binary frames (stdin bytes), and lifecycle /
// resize messages as JSON text frames.
func (w *connectWeb) handleWebPty(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		rw.Header().Set("Allow", "GET")
		writeWebJSON(rw, http.StatusMethodNotAllowed, map[string]any{"error": "仅支持 GET WebSocket 升级"})
		return
	}
	authCtx, err := w.ptyWebAuth(r)
	if err != nil {
		writeWebAuthError(rw, err)
		return
	}
	if w.app == nil {
		writeWebJSON(rw, http.StatusServiceUnavailable, map[string]any{"error": "Teamserver 实例不可用"})
		return
	}
	q := r.URL.Query()
	force := q.Get("force") == "1" || strings.EqualFold(q.Get("force"), "true")
	params := ptyOpenParams{
		SessionID:  q.Get("session_id"),
		Shell:      q.Get("shell"),
		Term:       q.Get("term"),
		EnvelopeID: q.Get("envelope_id"),
		Cols:       queryUint32(q, "cols"),
		Rows:       queryUint32(q, "rows"),
		Force:      force,
	}
	upgrader := websocket.Upgrader{
		ReadBufferSize: 4096, WriteBufferSize: 4096,
		Subprotocols: []string{"cs-pty-v1"},
		CheckOrigin:  ptyOriginAllowed,
	}
	conn, err := upgrader.Upgrade(rw, r, nil)
	if err != nil {
		return
	}
	defer conn.Close()

	var writeMu sync.Mutex
	writeText := func(v any) error {
		raw, merr := json.Marshal(v)
		if merr != nil {
			return merr
		}
		writeMu.Lock()
		defer writeMu.Unlock()
		return conn.WriteMessage(websocket.TextMessage, raw)
	}
	writeBinary := func(data []byte) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		return conn.WriteMessage(websocket.BinaryMessage, data)
	}
	writeClose := func(info ptyCloseInfo) {
		_ = writeText(map[string]any{
			"type": "close", "reason": info.Reason, "isReset": info.IsReset,
			"recordingArtifactId": info.ArtifactID, "recordingBytes": info.Bytes,
			"recordingTruncated": info.Truncated, "durationMs": info.Duration.Milliseconds(),
		})
	}
	sendErr := func(err error) {
		_ = writeText(map[string]any{
			"type": "error", "code": status.Code(err).String(), "message": err.Error(),
		})
	}

	session, verdict, warning, err := w.control.openPty(authCtx, params)
	if err != nil {
		sendErr(err)
		_ = conn.WriteControl(websocket.CloseMessage,
			websocket.FormatCloseMessage(websocket.ClosePolicyViolation, "pty open rejected"),
			time.Now().Add(time.Second))
		return
	}
	defer session.Finalize("operator_disconnected", true)

	var verdictJSON any
	if raw, merr := protojson.Marshal(verdict); merr == nil {
		var parsed any
		if json.Unmarshal(raw, &parsed) == nil {
			verdictJSON = parsed
		}
	}
	if err := writeText(map[string]any{
		"type": "open", "ptyId": session.ID(), "sessionId": params.SessionID,
		"traceId": session.TraceID(), "shell": session.Shell(), "cols": params.Cols, "rows": params.Rows,
		"warning": warning, "policyVerdict": verdictJSON,
	}); err != nil {
		return
	}

	done := make(chan struct{})
	defer close(done)
	inCh := make(chan ptyWSInbound, 16)
	go func() {
		send := func(msg ptyWSInbound) bool {
			select {
			case inCh <- msg:
				return true
			case <-done:
				return false
			}
		}
		for {
			mt, data, rerr := conn.ReadMessage()
			if rerr != nil {
				send(ptyWSInbound{err: rerr})
				return
			}
			switch mt {
			case websocket.BinaryMessage:
				if !send(ptyWSInbound{data: append([]byte(nil), data...)}) {
					return
				}
			case websocket.TextMessage:
				var ctl ptyWSControl
				if json.Unmarshal(data, &ctl) != nil {
					continue
				}
				if !send(ptyWSInbound{ctl: ctl, isCtl: true}) {
					return
				}
			}
		}
	}()

	ps := session.Stream()
	for {
		select {
		case <-r.Context().Done():
			session.Finalize("operator_disconnected", true)
			return
		case msg := <-inCh:
			if msg.err != nil {
				session.Finalize("operator_disconnected", true)
				return
			}
			if msg.isCtl {
				switch strings.ToLower(strings.TrimSpace(msg.ctl.Type)) {
				case "resize":
					if rerr := session.Resize(msg.ctl.Cols, msg.ctl.Rows); rerr != nil {
						_ = writeText(map[string]any{"type": "error", "message": rerr.Error()})
					}
				case "close":
					if msg.ctl.Reset {
						info := session.Finalize("operator_close_reset", true)
						writeClose(info)
						_ = conn.WriteControl(websocket.CloseMessage,
							websocket.FormatCloseMessage(websocket.CloseNormalClosure, "pty closed"),
							time.Now().Add(time.Second))
						return
					}
					session.RequestClose(false)
				case "ping":
					_ = writeText(map[string]any{"type": "pong"})
				}
				continue
			}
			if len(msg.data) > 0 {
				if werr := session.WriteInput(msg.data); werr != nil {
					sendErr(werr)
					session.Finalize("input_failed", true)
					return
				}
			}
		case ev := <-ps.Incoming():
			if ev.Closed {
				info := session.Finalize("remote_closed", ev.Reset)
				writeClose(info)
				return
			}
			if len(ev.Data) > 0 {
				session.RecordOutput(ev.Data)
				if werr := writeBinary(ev.Data); werr != nil {
					session.Finalize("operator_disconnected", true)
					return
				}
				_ = ps.Consume(len(ev.Data))
			}
		case <-ps.Done():
			info := session.Finalize("remote_closed", true)
			writeClose(info)
			return
		}
	}
}
