package server

import (
	"context"
	"crypto/x509"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"google.golang.org/protobuf/encoding/protojson"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

const (
	webEventHeartbeat = 15 * time.Second
	webEventPageSize  = 500
)

// handleWebEventStream streams outbox events to the Web workbench as
// Server-Sent Events. It mirrors ControlServer.WatchEvents: backfill from the
// outbox first, then forward live bus events, deduplicating by sequence and
// backfilling again whenever a gap appears (slow subscriber).
//
// Certificate-authenticated streams are registered with controlMTLS so a
// certificate revocation cancels the stream immediately; the heartbeat also
// re-validates the certificate to catch expiry without an explicit revoke.
func (w *connectWeb) handleWebEventStream(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeWebJSON(rw, http.StatusMethodNotAllowed, map[string]any{"error": "仅支持 GET"})
		return
	}
	ctx, _, err := w.authorizeAPI(r)
	if err != nil {
		writeWebAuthError(rw, err)
		return
	}
	principal, hasPrincipal := controlPrincipalFromContext(ctx)
	if hasPrincipal && !controlRoleAllowed(principal.Role, controlServicePrefix+"WatchEvents") {
		writeWebJSON(rw, http.StatusForbidden, map[string]any{"error": "当前证书角色无权订阅事件流"})
		return
	}
	flusher, ok := rw.(http.Flusher)
	if !ok {
		writeWebJSON(rw, http.StatusInternalServerError, map[string]any{"error": "当前连接不支持事件流"})
		return
	}
	if w.app == nil || w.app.bus == nil || w.app.store == nil {
		writeWebJSON(rw, http.StatusServiceUnavailable, map[string]any{"error": "事件流暂不可用"})
		return
	}

	streamCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	if w.app.appCtx != nil {
		// End long-lived streams when the Teamserver starts shutting down.
		stop := context.AfterFunc(w.app.appCtx, cancel)
		defer stop()
	}
	if hasPrincipal && w.app.controlMTLS != nil && principal.Serial != "" {
		unregister := w.app.controlMTLS.registerCall(principal.Serial, cancel)
		defer unregister()
	}
	var leaf *x509.Certificate
	if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
		leaf = r.TLS.PeerCertificates[0]
	}

	ch, unsubscribe := w.app.bus.Subscribe(256)
	defer unsubscribe()

	rw.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	rw.Header().Set("Cache-Control", "no-cache")
	rw.Header().Set("Connection", "keep-alive")
	rw.Header().Set("X-Accel-Buffering", "no")
	rw.WriteHeader(http.StatusOK)
	flusher.Flush()

	lastSent := parseEventSince(r)
	ctrl := w.control
	if ctrl == nil {
		ctrl = NewControlServer(w.app)
	}
	eventFilter := ctrl.newProjectEventFilter(ctx)
	send := func(ev *pb.Event) bool {
		raw, err := protojson.Marshal(ev)
		if err != nil {
			return false
		}
		if _, err := fmt.Fprintf(rw, "id: %d\ndata: %s\n\n", ev.GetSeq(), raw); err != nil {
			return false
		}
		flusher.Flush()
		return true
	}
	backfill := func() bool {
		for {
			rows, err := w.app.store.ListOutbox(streamCtx, int64(lastSent), webEventPageSize)
			if err != nil {
				return false
			}
			if len(rows) == 0 {
				return true
			}
			for _, row := range rows {
				if uint64(row.Seq) <= lastSent {
					continue
				}
				if eventFilter.allow(row.AggregateType, row.AggregateID) {
					if !send(outboxRowToPB(row)) {
						return false
					}
				}
				lastSent = uint64(row.Seq)
			}
			if len(rows) < webEventPageSize {
				return true
			}
		}
	}
	if !backfill() {
		return
	}

	heartbeat := time.NewTicker(webEventHeartbeat)
	defer heartbeat.Stop()
	for {
		select {
		case <-streamCtx.Done():
			return
		case ev, ok := <-ch:
			if !ok {
				return
			}
			if uint64(ev.Seq) <= lastSent {
				continue
			}
			if uint64(ev.Seq) > lastSent+1 {
				if !backfill() {
					return
				}
				if uint64(ev.Seq) <= lastSent {
					continue
				}
			}
			if !send(eventToPB(ev)) {
				return
			}
			lastSent = uint64(ev.Seq)
		case <-heartbeat.C:
			if leaf != nil && w.app.controlMTLS != nil {
				if _, _, err := w.app.controlMTLS.validateCertificate(leaf); err != nil {
					return
				}
			}
			if _, err := fmt.Fprint(rw, ": heartbeat\n\n"); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}

func parseEventSince(r *http.Request) uint64 {
	for _, raw := range []string{r.URL.Query().Get("since"), r.Header.Get("Last-Event-ID")} {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if n, err := strconv.ParseUint(raw, 10, 64); err == nil {
			return n
		}
	}
	return 0
}
