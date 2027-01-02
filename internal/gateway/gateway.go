// Package gateway terminates the implant-facing HTTP/1.1 carrier, performs
// Noise_IK handshakes and multiplexes encrypted frame bundles.
package gateway

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"time"

	"github.com/flynn/noise"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/hbpolicy"
	"github.com/cyberstrike/cyberstrike/internal/id"
	"github.com/cyberstrike/cyberstrike/internal/noisechan"
	"github.com/cyberstrike/cyberstrike/internal/oob"
	"github.com/cyberstrike/cyberstrike/internal/pivot"
	"github.com/cyberstrike/cyberstrike/internal/store"
	"github.com/cyberstrike/cyberstrike/internal/task"
	"github.com/cyberstrike/cyberstrike/internal/wire"
	"github.com/cyberstrike/cyberstrike/internal/worldmodel"
)

const (
	maxBodyBytes        = 2 << 20 // 2 MiB for M1 payloads
	transportHeader     = "X-CS-Transport"
	contentTypeProtobuf = "application/x-protobuf"
)

type relayParentContextKey struct{}

func relayParentFromContext(ctx context.Context) string {
	parent, _ := ctx.Value(relayParentContextKey{}).(string)
	return parent
}

type transport struct {
	mu             sync.Mutex
	sessionID      string
	listenerID     string
	epoch          uint32
	serverKeyEpoch uint32
	createdAt      time.Time
	bytesIn        uint64
	bytesOut       uint64
	rekeyNotified  bool

	lastEndpointGen uint32
	lastPolicyGen   uint32
	lastTrafficGen  uint32
	controlSeq      uint64
	recv            *noise.CipherState
	send            *noise.CipherState
	lastRecvSeq     uint64
	nextSendSeq     uint64
	lastSeen        time.Time
}

// StaticKeySlot is one server static Noise_IK key accepted for handshakes.
type StaticKeySlot struct {
	Epoch uint32
	Key   noise.DHKey
}

// ServerKeyAnnouncement is the signed current server static key pushed to
// transports that still use an older static key epoch.
type ServerKeyAnnouncement struct {
	Epoch     uint32
	PublicKey []byte
	Signature []byte
}

// ServerKeySource supplies the Teamserver static key ring to the gateway:
// HandshakeSlots returns the keys accepted for new handshakes (current, then
// previous during the retirement grace window) and ServerKeyAnnouncement
// returns the cold-root signed current key once a rotation has been activated.
type ServerKeySource interface {
	HandshakeSlots() []StaticKeySlot
	ServerKeyAnnouncement() *ServerKeyAnnouncement
}

// BlobHandler owns M8-3 in-band blob transfers (FRAME_TYPE_BLOB chunks and
// BLOB_INIT/BLOB_FINALIZE control messages). It may be nil, in which case
// blob frames are ignored.
type BlobHandler interface {
	InitTransfer(ctx context.Context, sessionID string, in *pb.BlobInit) *pb.BlobInitAck
	HandleChunk(ctx context.Context, sessionID string, chunk *pb.BlobChunk) error
	Finalize(ctx context.Context, sessionID string, fin *pb.BlobFinalize) *pb.BlobFinalizeAck
	DrainAcks(sessionID string) []*pb.ControlMessage
}

// Gateway implements http.Handler for /v1/handshake and /v1/poll.
type Gateway struct {
	store        *store.Store
	world        *worldmodel.Service
	tasks        *task.Engine
	pivot        *pivot.Manager
	relay        *pivot.RelayManager
	blobHandler  BlobHandler
	oobHub       *oob.Hub
	serverKeys   ServerKeySource
	transportsMu sync.RWMutex
	transports   map[string]*transport
	logger       *slog.Logger
	now          func() time.Time
	// Transport rekey thresholds. Zero disables the corresponding trigger.
	RekeyAfterBytes uint64
	RekeyAfterAge   time.Duration
	// shapingProbeHandler receives in-band ShapingProbeResult control frames
	// reported by canary implants (M9 canary rollout).
	shapingProbeHandler func(ctx context.Context, sessionID string, res *pb.ShapingProbeResult)
	// telemetryHandler receives bounded FRAME_TYPE_TELEMETRY payloads after
	// task results in the same poll have been committed (used for async BOF
	// job reconciliation).
	telemetryHandler func(sessionID string, payload []byte)
	// dnsOpts configures the DNS TXT tunnel carrier (SetDNSOptions).
	dnsOpts DNSOptions
}

func New(s *store.Store, w *worldmodel.Service, t *task.Engine, serverKeys ServerKeySource, pivotManager *pivot.Manager, blobHandler BlobHandler, logger *slog.Logger) *Gateway {
	if logger == nil {
		logger = slog.Default()
	}
	g := &Gateway{
		store: s, world: w, tasks: t, serverKeys: serverKeys, pivot: pivotManager,
		blobHandler: blobHandler,
		transports:  make(map[string]*transport), logger: logger,
		now: func() time.Time { return time.Now().UTC() },
	}
	g.relay = pivot.NewRelayManager(g.serveRelayedHTTP)
	return g
}

// SetOOBHub attaches the optional zero-knowledge OOB chunk hub to the gateway
// so /oob/<transfer>/<index> requests are served alongside the implant carrier.
func (g *Gateway) SetOOBHub(h *oob.Hub) { g.oobHub = h }

// SetShapingProbeHandler registers the callback invoked for in-band canary
// ShapingProbeResult control frames received from implants.
func (g *Gateway) SetShapingProbeHandler(fn func(ctx context.Context, sessionID string, res *pb.ShapingProbeResult)) {
	g.shapingProbeHandler = fn
}

// SetTelemetryHandler registers a callback for bounded telemetry payloads.
// It runs synchronously after task results from the same poll are committed.
func (g *Gateway) SetTelemetryHandler(fn func(sessionID string, payload []byte)) {
	g.telemetryHandler = fn
}

// serveRelayedHTTP executes a child's relayed HTTP carrier request against
// this same gateway handler. The child's L2 Noise envelope is already intact
// inside the request body; Teamserver performs the child's real handshake/poll
// while only the parent's L2 channel carried the RELAY frame.
func (g *Gateway) serveRelayedHTTP(parentSessionID string, req *pb.RelayHTTPRequest) *pb.RelayHTTPResponse {
	return g.serveRelayedHTTPDepth(parentSessionID, req, 1)
}

const maxRelayDepth = 4

func (g *Gateway) serveRelayedHTTPDepth(parentSessionID string, req *pb.RelayHTTPRequest, depth int) *pb.RelayHTTPResponse {
	resp := &pb.RelayHTTPResponse{RequestId: req.GetRequestId()}
	defer func() {
		if r := recover(); r != nil {
			resp.StatusCode = http.StatusInternalServerError
			resp.Error = fmt.Sprintf("relay handler panic: %v", r)
		}
	}()
	if depth > maxRelayDepth {
		resp.StatusCode = http.StatusLoopDetected
		resp.Error = "relay nesting depth exceeded"
		return resp
	}
	// Validate the parent session remains active and authorized before
	// relaying a child's carrier on its behalf.
	if g.store != nil {
		var state string
		var revoked int
		err := g.store.DB().QueryRowContext(context.Background(),
			`SELECT state, revoked FROM sessions WHERE session_id = ?`, parentSessionID).Scan(&state, &revoked)
		if err != nil {
			resp.StatusCode = http.StatusForbidden
			resp.Error = "parent session unavailable"
			return resp
		}
		if revoked != 0 || state == "CLOSED" || state == "REVOKED" {
			resp.StatusCode = http.StatusForbidden
			resp.Error = "parent session closed or revoked"
			return resp
		}
		if state != "ONLINE" && state != "SUSPENDED_OFFLINE" {
			resp.StatusCode = http.StatusForbidden
			resp.Error = "parent session offline"
			return resp
		}
	}
	if len(req.GetBody()) > maxBodyBytes {
		resp.StatusCode = http.StatusRequestEntityTooLarge
		resp.Error = "relayed body too large"
		return resp
	}
	path := strings.TrimSpace(req.GetPath())
	if path == "" || !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	// Only L2 envelope paths (and /v1/ws frame action) may be relayed; prevent
	// recursive relay amplification or OOB admin path access.
	if path != "/v1/handshake" && path != "/v1/poll" && path != "/v1/ws" {
		resp.StatusCode = http.StatusNotFound
		resp.Error = "relay path not allowed"
		return resp
	}
	method := req.GetMethod()
	if method == "" {
		method = http.MethodPost
	}
	hreq, err := http.NewRequest(method, "http://relay.local"+path, bytes.NewReader(req.GetBody()))
	if err != nil {
		resp.StatusCode = http.StatusBadRequest
		resp.Error = err.Error()
		return resp
	}
	for k, v := range req.GetHeaders() {
		switch strings.ToLower(k) {
		case "host":
			hreq.Host = v
		case "content-length", "connection", "transfer-encoding":
			// Reconstructed from body by the internal request.
		default:
			hreq.Header.Set(k, v)
		}
	}
	ctx := context.WithValue(hreq.Context(), relayParentContextKey{}, parentSessionID)
	ctx = context.WithValue(ctx, relayDepthContextKey{}, depth)
	hreq = hreq.WithContext(ctx)
	rec := httptest.NewRecorder()
	g.ServeHTTP(rec, hreq)
	resp.StatusCode = int32(rec.Code)
	resp.Headers = map[string]string{}
	for k, vals := range rec.Header() {
		resp.Headers[k] = strings.Join(vals, ", ")
	}
	resp.Body = append([]byte(nil), rec.Body.Bytes()...)
	return resp
}

type relayDepthContextKey struct{}

func relayDepthFromContext(ctx context.Context) int {
	d, _ := ctx.Value(relayDepthContextKey{}).(int)
	if d <= 0 {
		return 1
	}
	return d
}

func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if g.oobHub != nil && strings.HasPrefix(r.URL.Path, "/oob/") {
		g.oobHub.ServeHTTP(w, r)
		return
	}
	switch r.URL.Path {
	case "/v1/handshake":
		g.handleHandshake(w, r)
	case "/v1/poll":
		g.handlePoll(w, r)
	case "/v1/ws":
		g.handleWS(w, r)
	case "/v1/doh", "/dns-query":
		g.handleDoH(w, r)
	default:
		if isWebSocketUpgradeRequest(r) {
			g.handleBeaconWS(w, r)
			return
		}
		g.handleBeaconHTTP(w, r)
	}
}

// acceptNoiseHandshake tries each accepted server static key slot against a
// Noise_IK initiator message and returns the matching handshake state, the
// decrypted first payload and the slot epoch. A wrong static key simply fails
// the AEAD open, so trying current then previous is safe.
func acceptNoiseHandshake(slots []StaticKeySlot, noiseMessage []byte) (*noise.HandshakeState, []byte, uint32) {
	for _, slot := range slots {
		candidate, err := noisechan.NewResponder(slot.Key)
		if err != nil {
			continue
		}
		payload, _, _, err := candidate.ReadMessage(nil, noiseMessage)
		if err != nil {
			continue
		}
		return candidate, payload, slot.Epoch
	}
	return nil, nil, 0
}

func (g *Gateway) handleHandshake(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	if err != nil {
		http.Error(w, "body too large", http.StatusRequestEntityTooLarge)
		return
	}
	out, status, msg := g.processHandshake(r.Context(), body)
	if status != http.StatusOK {
		http.Error(w, msg, status)
		return
	}
	w.Header().Set("Content-Type", contentTypeProtobuf)
	_, _ = w.Write(out)
}

func (g *Gateway) processHandshake(ctx context.Context, body []byte) ([]byte, int, string) {
	var hsMsg pb.HandshakeMessage
	if err := proto.Unmarshal(body, &hsMsg); err != nil {
		return nil, http.StatusBadRequest, "bad handshake message"
	}

	// Dual-slot server static key: try each accepted slot until one decrypts
	// the initiator's Noise_IK message.
	var slots []StaticKeySlot
	if g.serverKeys != nil {
		slots = g.serverKeys.HandshakeSlots()
	}
	hs, plain, serverKeyEpoch := acceptNoiseHandshake(slots, hsMsg.GetNoiseMessage())
	if hs == nil {
		return nil, http.StatusUnauthorized, "handshake rejected"
	}
	peerStatic := hs.PeerStatic()
	if len(peerStatic) == 0 {
		return nil, http.StatusUnauthorized, "missing initiator key"
	}

	var implantUUID, listenerID, status string
	err := g.store.DB().QueryRowContext(ctx, `
SELECT implant_uuid, listener_id, status FROM implants WHERE static_public_key = ?`,
		peerStatic).Scan(&implantUUID, &listenerID, &status)
	if errors.Is(err, sql.ErrNoRows) || status != "ACTIVE" {
		return nil, http.StatusForbidden, "unknown implant"
	}
	if err != nil {
		return nil, http.StatusInternalServerError, "lookup failed"
	}

	var report pb.CheckinReport
	if err := proto.Unmarshal(plain, &report); err != nil {
		return nil, http.StatusBadRequest, "bad check-in report"
	}
	if report.GetImplantUuid() == "" {
		report.ImplantUuid = implantUUID
	}
	if report.GetImplantUuid() != implantUUID {
		return nil, http.StatusForbidden, "identity mismatch"
	}
	if report.GetSleepSec() == 0 {
		report.SleepSec = 1
	}
	if report.GetJitterPct() == 0 {
		report.JitterPct = 10
	}

	var vrfID, allowedCIDRs string
	var listenerStatus string
	err = g.store.DB().QueryRowContext(ctx, `
SELECT vrf_id, allowed_cidrs_json, status FROM listeners WHERE listener_id = ?`, listenerID).
		Scan(&vrfID, &allowedCIDRs, &listenerStatus)
	if errors.Is(err, sql.ErrNoRows) || listenerStatus != "ACTIVE" {
		return nil, http.StatusForbidden, "listener unavailable"
	}
	if err != nil {
		return nil, http.StatusInternalServerError, "listener lookup failed"
	}
	if err := enforceAllowedCIDRs(allowedCIDRs, report.GetIpAddresses()); err != nil {
		return nil, http.StatusForbidden, err.Error()
	}
	policyVersion := g.currentPolicyVersion(ctx)

	requestedEpoch := hsMsg.GetKeyEpoch()
	var existingEpoch uint32
	hasSession := true
	err = g.store.DB().QueryRowContext(ctx, `
SELECT key_epoch FROM sessions
WHERE implant_uuid = ? AND state IN ('ONLINE', 'SUSPENDED_OFFLINE')
ORDER BY created_at DESC LIMIT 1`, implantUUID).Scan(&existingEpoch)
	if errors.Is(err, sql.ErrNoRows) {
		hasSession = false
	} else if err != nil {
		return nil, http.StatusInternalServerError, "session lookup failed"
	}
	epoch, rekey, ok := resolveKeyEpoch(requestedEpoch, existingEpoch, hasSession)
	if !ok {
		return nil, http.StatusConflict, "key epoch conflict"
	}

	traceID := id.New()
	parentSessionID := relayParentFromContext(ctx)
	if depth := relayDepthFromContext(ctx); parentSessionID != "" && depth >= maxRelayDepth {
		return nil, http.StatusForbidden, "relay nesting depth exceeded"
	}
	sessionID, err := g.world.RegisterCheckin(ctx, worldmodel.CheckinInput{
		TraceID: traceID, ListenerID: listenerID, VRFID: vrfID,
		ImplantUUID: implantUUID, ParentSessionID: parentSessionID,
		Report: &report, Now: g.now(), Rekey: rekey,
	})
	if err != nil {
		g.logger.Error("check-in registration failed", "trace_id", traceID, "err", err)
		return nil, http.StatusInternalServerError, "check-in failed"
	}
	if err := g.store.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx,
			`UPDATE sessions SET key_epoch = ?, server_key_epoch = ? WHERE session_id = ?`,
			epoch, serverKeyEpoch, sessionID)
		return err
	}); err != nil {
		g.logger.Error("key epoch persist failed", "session_id", sessionID, "err", err)
		return nil, http.StatusInternalServerError, "key epoch failed"
	}
	ackSleep, ackJitter := report.GetSleepSec(), report.GetJitterPct()
	var repSleep, repJitter, hbSleep, hbJitter, hbGen uint32
	if sleepErr := g.store.DB().QueryRowContext(ctx, `
SELECT sleep_sec, jitter_pct, hb_sleep_sec, hb_jitter_pct, hb_generation FROM sessions WHERE session_id = ?`, sessionID).
		Scan(&repSleep, &repJitter, &hbSleep, &hbJitter, &hbGen); sleepErr == nil {
		effSleep, effJitter := hbpolicy.Override{Generation: hbGen, SleepSec: hbSleep, JitterPct: hbJitter}.Effective(repSleep, repJitter)
		if effSleep > 0 {
			ackSleep, ackJitter = effSleep, effJitter
		}
	}
	transportID := id.Random(24)
	ack := &pb.CheckinAck{
		SessionId: sessionID, TransportId: transportID,
		SleepSec: ackSleep, JitterPct: ackJitter,
		ServerTime: timestamppb.New(g.now()), PolicyVersion: policyVersion,
	}
	ackBytes, err := proto.Marshal(ack)
	if err != nil {
		return nil, http.StatusInternalServerError, "ack encode failed"
	}
	msg2, recvCS, sendCS, err := hs.WriteMessage(nil, ackBytes)
	if err != nil || recvCS == nil || sendCS == nil {
		return nil, http.StatusInternalServerError, "handshake finish failed"
	}
	g.transportsMu.Lock()
	for id, other := range g.transports {
		if other.sessionID == sessionID {
			delete(g.transports, id)
		}
	}
	g.transports[transportID] = &transport{
		sessionID: sessionID, listenerID: listenerID, epoch: epoch, serverKeyEpoch: serverKeyEpoch,
		createdAt: g.now(),
		recv:      recvCS, send: sendCS,
		lastRecvSeq: 0, nextSendSeq: 1, lastSeen: g.now(),
	}
	g.transportsMu.Unlock()

	resp, err := proto.Marshal(&pb.HandshakeMessage{NoiseMessage: msg2, KeyEpoch: epoch, ServerKeyEpoch: serverKeyEpoch})
	if err != nil {
		return nil, http.StatusInternalServerError, "response encode failed"
	}
	g.logger.Info("session check-in", "trace_id", traceID, "session_id", sessionID,
		"implant_uuid", implantUUID, "listener_id", listenerID, "vrf_id", vrfID,
		"key_epoch", epoch, "server_key_epoch", serverKeyEpoch, "rekey", rekey)
	return resp, http.StatusOK, ""
}

// currentPolicyVersion returns a monotonically increasing identifier for the
// currently active policy bundle, or 1 when no bundles have been persisted.
func (g *Gateway) currentPolicyVersion(ctx context.Context) uint32 {
	if g == nil || g.store == nil || g.store.DB() == nil {
		return 1
	}
	var count int64
	if err := g.store.DB().QueryRowContext(ctx, `SELECT COUNT(1) FROM policy_bundles`).Scan(&count); err != nil {
		return 1
	}
	if count <= 0 {
		return 1
	}
	return uint32(count)
}

// enforceAllowedCIDRs validates reported implant IPs against the listener's
// allowed_cidrs_json. An empty list means no listener-level restriction (the
// task engine still enforces RoE before any task dispatch).
func enforceAllowedCIDRs(allowedJSON string, ips []string) error {
	raw := strings.TrimSpace(allowedJSON)
	if raw == "" || raw == "[]" || raw == "null" {
		return nil
	}
	var cidrs []string
	if err := json.Unmarshal([]byte(raw), &cidrs); err != nil {
		return errors.New("listener allowed CIDR scope is invalid")
	}
	if len(cidrs) == 0 {
		return nil
	}
	networks := make([]*net.IPNet, 0, len(cidrs))
	for _, c := range cidrs {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		if _, n, err := net.ParseCIDR(c); err == nil {
			networks = append(networks, n)
			continue
		}
		ip := net.ParseIP(c)
		if ip == nil {
			return fmt.Errorf("listener allowed CIDR scope contains invalid entry %q", c)
		}
		bits := 128
		if ip.To4() != nil {
			ip = ip.To4()
			bits = 32
		}
		networks = append(networks, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
	}
	if len(networks) == 0 {
		return nil
	}
	var reported []net.IP
	for _, rawIP := range ips {
		if ip := net.ParseIP(strings.TrimSpace(rawIP)); ip != nil {
			reported = append(reported, ip)
		}
	}
	if len(reported) == 0 {
		return nil
	}
	for _, ip := range reported {
		allowed := false
		for _, n := range networks {
			if n.Contains(ip) {
				allowed = true
				break
			}
		}
		if !allowed {
			return fmt.Errorf("target IP %s is outside the listener allowed CIDR scope", ip.String())
		}
	}
	return nil
}

func (g *Gateway) handlePoll(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	transportID := r.Header.Get(transportHeader)
	if transportID == "" {
		http.Error(w, "missing transport", http.StatusUnauthorized)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	if err != nil {
		http.Error(w, "body too large", http.StatusRequestEntityTooLarge)
		return
	}
	out, status, msg := g.processPoll(r.Context(), transportID, body)
	if status != http.StatusOK {
		http.Error(w, msg, status)
		return
	}
	w.Header().Set("Content-Type", contentTypeProtobuf)
	_, _ = w.Write(out)
}

func (g *Gateway) processPoll(ctx context.Context, transportID string, body []byte) ([]byte, int, string) {
	g.transportsMu.RLock()
	t := g.transports[transportID]
	g.transportsMu.RUnlock()
	if t == nil {
		return nil, http.StatusUnauthorized, "unknown transport"
	}
	var env pb.SealedEnvelope
	if err := proto.Unmarshal(body, &env); err != nil {
		return nil, http.StatusBadRequest, "bad envelope"
	}
	if env.GetKeyEpoch() != 0 && env.GetKeyEpoch() != t.epoch {
		return nil, http.StatusConflict, "stale key epoch"
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	if env.GetSequence() <= t.lastRecvSeq {
		return nil, http.StatusConflict, "replay rejected"
	}
	plain, err := noisechan.Open(t.recv, env.GetSequence(), env.GetCiphertext())
	if err != nil {
		return nil, http.StatusBadRequest, "decrypt failed"
	}
	t.lastRecvSeq = env.GetSequence()
	t.lastSeen = g.now()
	t.bytesIn += uint64(len(body))

	bundle, err := wire.DecodeFrameBundle(plain)
	if err != nil {
		return nil, http.StatusBadRequest, "bad frame bundle"
	}

	var results []*pb.TaskResult
	var blobReplies []*pb.ControlMessage
	var telemetryPayloads [][]byte
	for _, frame := range bundle.GetFrames() {
		switch frame.GetHeader().GetType() {
		case pb.FrameType_FRAME_TYPE_CONTROL:
			var cm pb.ControlMessage
			if err := proto.Unmarshal(frame.GetPayload(), &cm); err != nil {
				return nil, http.StatusBadRequest, "bad control frame"
			}
			if hb := cm.GetHeartbeat(); hb != nil && hb.GetSessionId() != "" && hb.GetSessionId() != t.sessionID {
				return nil, http.StatusForbidden, "session mismatch"
			}
			if tc := cm.GetTaskCancelled(); tc != nil {
				if err := g.tasks.HandleTaskCancelled(ctx, t.sessionID, tc); err != nil {
					g.logger.Error("task cancelled handling failed", "session_id", t.sessionID, "err", err)
					return nil, http.StatusInternalServerError, "cancel handling failed"
				}
			}
			if rr := cm.GetTaskStateReply(); rr != nil {
				if err := g.tasks.HandleTaskStateReply(ctx, t.sessionID, rr); err != nil {
					g.logger.Error("task state reply handling failed", "session_id", t.sessionID, "err", err)
					return nil, http.StatusInternalServerError, "state reply handling failed"
				}
			}
			if reply := g.handleBlobControl(ctx, t.sessionID, &cm); reply != nil {
				blobReplies = append(blobReplies, reply)
			}
			if pr := cm.GetShapingProbeResult(); pr != nil && g.shapingProbeHandler != nil {
				g.shapingProbeHandler(ctx, t.sessionID, pr)
			}
		case pb.FrameType_FRAME_TYPE_TASK:
			var res pb.TaskResult
			if err := proto.Unmarshal(frame.GetPayload(), &res); err != nil {
				return nil, http.StatusBadRequest, "bad task result frame"
			}
			results = append(results, &res)
		case pb.FrameType_FRAME_TYPE_BLOB:
			if err := g.handleBlobChunkFrame(ctx, t.sessionID, frame); err != nil {
				return nil, http.StatusBadRequest, err.Error()
			}
		case pb.FrameType_FRAME_TYPE_TELEMETRY:
			// Target telemetry is untrusted data; persist it as an observation
			// payload (bounded) rather than silently dropping it.
			if payload := frame.GetPayload(); len(payload) > 0 {
				limit := len(payload)
				if limit > 16<<10 {
					limit = 16 << 10
				}
				telemetry := append([]byte(nil), payload[:limit]...)
				if g.telemetryHandler != nil {
					telemetryPayloads = append(telemetryPayloads, telemetry)
				}
				go g.persistTelemetryObservation(t.sessionID, frame, telemetry)
			}
		case pb.FrameType_FRAME_TYPE_PIVOT:
			if g.pivot != nil {
				if err := g.pivot.HandleFrame(t.sessionID, frame); err != nil {
					g.logger.Warn("pivot frame rejected", "session_id", t.sessionID, "err", err)
				}
			}
		case pb.FrameType_FRAME_TYPE_RELAY:
			if g.relay != nil {
				if err := g.relay.HandleFrame(t.sessionID, frame); err != nil {
					g.logger.Warn("relay frame rejected", "session_id", t.sessionID, "err", err)
				}
			}
		}
	}
	if g.blobHandler != nil {
		blobReplies = append(blobReplies, g.blobHandler.DrainAcks(t.sessionID)...)
	}

	if err := g.tasks.HandleResults(ctx, t.sessionID, results); err != nil {
		g.logger.Error("task result handling failed", "session_id", t.sessionID, "err", err)
		return nil, http.StatusInternalServerError, "result handling failed"
	}
	if g.telemetryHandler != nil {
		for _, payload := range telemetryPayloads {
			g.telemetryHandler(t.sessionID, payload)
		}
	}
	now := g.now()
	touch, err := g.tasks.TouchSession(ctx, t.sessionID, now)
	if err != nil {
		g.logger.Error("heartbeat update failed", "session_id", t.sessionID, "err", err)
		return nil, http.StatusInternalServerError, "heartbeat failed"
	}
	var dispatches []*pb.TaskDispatch
	if !touch.Resumed {
		if err := g.tasks.ProbeOverdue(ctx, t.sessionID, now); err != nil {
			g.logger.Warn("probe overdue scan failed", "session_id", t.sessionID, "err", err)
		}
		dispatches, err = g.tasks.DispatchForSession(ctx, t.sessionID)
		if err != nil {
			g.logger.Error("task dispatch failed", "session_id", t.sessionID, "err", err)
			return nil, http.StatusInternalServerError, "dispatch failed"
		}
	}
	var pivotFrames []*pb.Frame
	if g.pivot != nil {
		pivotFrames = g.pivot.DrainOutbound(t.sessionID, 32, 256<<10)
	}
	if g.relay != nil {
		relayFrames := g.relay.DrainOutbound(t.sessionID, 32, 256<<10)
		pivotFrames = append(pivotFrames, relayFrames...)
	}
	endpointFrame, err := g.endpointUpdateFrame(ctx, t)
	if err != nil {
		g.logger.Warn("endpoint update lookup failed", "session_id", t.sessionID, "err", err)
	}
	controlFrames, err := g.drainControlOutbox(ctx, t.sessionID, now)
	if err != nil {
		g.logger.Error("control outbox drain failed", "session_id", t.sessionID, "err", err)
		return nil, http.StatusInternalServerError, "control outbox failed"
	}
	extraFrames := make([]*pb.Frame, 0, 4+len(controlFrames)+len(blobReplies))
	if endpointFrame != nil {
		extraFrames = append(extraFrames, endpointFrame)
	}
	policyFrame, err := g.heartbeatPolicyFrame(ctx, t)
	if err != nil {
		g.logger.Warn("heartbeat policy lookup failed", "session_id", t.sessionID, "err", err)
	}
	if policyFrame != nil {
		extraFrames = append(extraFrames, policyFrame)
	}
	trafficFrame, err := g.trafficPolicyFrame(ctx, t)
	if err != nil {
		g.logger.Warn("traffic policy lookup failed", "session_id", t.sessionID, "err", err)
	}
	if trafficFrame != nil {
		extraFrames = append(extraFrames, trafficFrame)
	}
	if keyUpdate := g.serverKeyUpdateFrame(t); keyUpdate != nil {
		extraFrames = append(extraFrames, keyUpdate)
	}
	if notice := g.rekeyNoticeFrame(t, now); notice != nil {
		extraFrames = append(extraFrames, notice)
	}
	// Control frame sequence numbers are monotonically assigned per transport
	// so multiple control frames in one bundle never collide.
	for _, f := range extraFrames {
		if f.GetHeader() != nil && f.GetHeader().GetType() == pb.FrameType_FRAME_TYPE_CONTROL {
			t.controlSeq++
			f.Header.Sequence = t.controlSeq
		}
	}
	for _, f := range controlFrames {
		if f.GetHeader() != nil {
			t.controlSeq++
			f.Header.Sequence = t.controlSeq
		}
		extraFrames = append(extraFrames, f)
	}
	for _, cm := range blobReplies {
		payload, err := wire.MarshalDeterministic(cm)
		if err != nil {
			continue
		}
		t.controlSeq++
		extraFrames = append(extraFrames, &pb.Frame{
			Header: &pb.FrameHeader{
				Version: wire.FrameVersion, Type: pb.FrameType_FRAME_TYPE_CONTROL,
				Priority: pb.FramePriority_FRAME_PRIORITY_P0, Sequence: t.controlSeq,
				PayloadSize: uint32(len(payload)),
			},
			Payload: payload,
		})
	}
	respBundle, err := buildDispatchBundle(dispatches, pivotFrames, extraFrames...)
	if err != nil {
		return nil, http.StatusInternalServerError, "dispatch encode failed"
	}
	plainResp, err := wire.EncodeFrameBundle(respBundle)
	if err != nil {
		return nil, http.StatusInternalServerError, "bundle encode failed"
	}
	sendSeq := t.nextSendSeq
	t.nextSendSeq++
	ct, err := noisechan.Seal(t.send, sendSeq, plainResp)
	if err != nil {
		return nil, http.StatusInternalServerError, "seal failed"
	}
	out, err := proto.Marshal(&pb.SealedEnvelope{KeyEpoch: t.epoch, Sequence: sendSeq, Ciphertext: ct})
	if err != nil {
		return nil, http.StatusInternalServerError, "envelope encode failed"
	}
	t.bytesOut += uint64(len(out))
	return out, http.StatusOK, ""
}

// handleBlobControl routes BLOB_INIT/BLOB_FINALIZE control messages to the
// blob handler and returns the ack control message to send back, if any.
func (g *Gateway) handleBlobControl(ctx context.Context, sessionID string, cm *pb.ControlMessage) *pb.ControlMessage {
	if g.blobHandler == nil || cm == nil {
		return nil
	}
	if init := cm.GetBlobInit(); init != nil {
		return &pb.ControlMessage{
			Body: &pb.ControlMessage_BlobInitAck{BlobInitAck: g.blobHandler.InitTransfer(ctx, sessionID, init)},
		}
	}
	if fin := cm.GetBlobFinalize(); fin != nil {
		return &pb.ControlMessage{
			Body: &pb.ControlMessage_BlobFinalizeAck{BlobFinalizeAck: g.blobHandler.Finalize(ctx, sessionID, fin)},
		}
	}
	return nil
}

// handleBlobChunkFrame decodes one FRAME_TYPE_BLOB chunk and passes it to the
// blob handler. Malformed frames return an error (the poll is rejected as a
// protocol violation); chunks the handler rejects are only logged because the
// sender retransmits whatever the BlobAck bitmap still misses.
func (g *Gateway) handleBlobChunkFrame(ctx context.Context, sessionID string, frame *pb.Frame) error {
	if g.blobHandler == nil {
		return nil
	}
	var chunk pb.BlobChunk
	if err := proto.Unmarshal(frame.GetPayload(), &chunk); err != nil {
		return fmt.Errorf("bad blob chunk frame: %w", err)
	}
	if err := g.blobHandler.HandleChunk(ctx, sessionID, &chunk); err != nil && g.logger != nil {
		g.logger.Warn("blob chunk rejected", "session_id", sessionID,
			"transfer_id", chunk.GetTransferId(), "chunk_index", chunk.GetChunkIndex(), "err", err)
	}
	return nil
}

func (g *Gateway) drainControlOutbox(ctx context.Context, sessionID string, now time.Time) ([]*pb.Frame, error) {
	var frames []*pb.Frame
	err := g.store.Write(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `
SELECT queue_id, payload_blob FROM control_outbox
WHERE session_id = ? AND sent_at = 0 ORDER BY queue_id LIMIT 32`, sessionID)
		if err != nil {
			return err
		}
		type row struct {
			id      int64
			payload []byte
		}
		var pending []row
		for rows.Next() {
			var r row
			if err := rows.Scan(&r.id, &r.payload); err != nil {
				rows.Close()
				return err
			}
			pending = append(pending, r)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
		for i, r := range pending {
			if _, err := tx.ExecContext(ctx, `UPDATE control_outbox SET sent_at = ? WHERE queue_id = ?`, now.UnixMilli(), r.id); err != nil {
				return err
			}
			frames = append(frames, &pb.Frame{
				Header: &pb.FrameHeader{
					Version: wire.FrameVersion, Type: pb.FrameType_FRAME_TYPE_CONTROL,
					Priority: pb.FramePriority_FRAME_PRIORITY_P0, Sequence: uint64(100 + i),
					PayloadSize: uint32(len(r.payload)),
				},
				Payload: r.payload,
			})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return frames, nil
}

func (g *Gateway) endpointUpdateFrame(ctx context.Context, t *transport) (*pb.Frame, error) {
	var gen uint32
	err := g.store.DB().QueryRowContext(ctx, `SELECT endpoint_generation FROM listeners WHERE listener_id = ?`, t.listenerID).Scan(&gen)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if gen <= t.lastEndpointGen {
		return nil, nil
	}
	rows, err := g.store.DB().QueryContext(ctx, `
SELECT uri, transport, priority, not_before_at, expires_at
FROM listener_endpoints WHERE listener_id = ? ORDER BY priority, uri`, t.listenerID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var endpoints []*pb.EndpointCandidate
	for rows.Next() {
		var uri, transport string
		var priority uint32
		var notBefore, expires int64
		if err := rows.Scan(&uri, &transport, &priority, &notBefore, &expires); err != nil {
			return nil, err
		}
		ep := &pb.EndpointCandidate{Uri: uri, Transport: transport, Priority: priority}
		if notBefore > 0 {
			ep.NotBefore = timestamppb.New(time.UnixMilli(notBefore).UTC())
		}
		if expires > 0 {
			ep.ExpiresAt = timestamppb.New(time.UnixMilli(expires).UTC())
		}
		endpoints = append(endpoints, ep)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	t.lastEndpointGen = gen
	if len(endpoints) == 0 {
		return nil, nil
	}
	msg := &pb.ControlMessage{Body: &pb.ControlMessage_UpdateEndpoints{
		UpdateEndpoints: &pb.UpdateEndpoints{Endpoints: endpoints, RolloutGeneration: gen},
	}}
	payload, err := wire.MarshalDeterministic(msg)
	if err != nil {
		return nil, err
	}
	return &pb.Frame{
		Header: &pb.FrameHeader{
			Version: wire.FrameVersion, Type: pb.FrameType_FRAME_TYPE_CONTROL,
			Priority: pb.FramePriority_FRAME_PRIORITY_P0, Sequence: 1, PayloadSize: uint32(len(payload)),
		},
		Payload: payload,
	}, nil
}

func buildDispatchBundle(dispatches []*pb.TaskDispatch, pivotFrames []*pb.Frame, extraFrames ...*pb.Frame) (*pb.FrameBundle, error) {
	bundle := &pb.FrameBundle{Version: wire.BundleVersion}
	for i, d := range dispatches {
		payload, err := wire.MarshalDeterministic(d)
		if err != nil {
			return nil, err
		}
		bundle.Frames = append(bundle.Frames, &pb.Frame{
			Header: &pb.FrameHeader{
				Version: wire.FrameVersion, Type: pb.FrameType_FRAME_TYPE_TASK,
				Priority: pb.FramePriority_FRAME_PRIORITY_TASK_RESULT, Sequence: uint64(i + 1),
				TaskId: d.GetTaskId(), PayloadSize: uint32(len(payload)),
			},
			Payload: payload,
		})
	}
	bundle.Frames = append(bundle.Frames, pivotFrames...)
	for _, f := range extraFrames {
		if f != nil {
			bundle.Frames = append(bundle.Frames, f)
		}
	}
	return bundle, nil
}

// DropSessions removes transports for the given session ids so the next poll
// is rejected and the implant must re-handshake (which fails after revocation).
func (g *Gateway) DropSessions(sessionIDs map[string]bool) {
	if len(sessionIDs) == 0 {
		return
	}
	g.transportsMu.Lock()
	for id, t := range g.transports {
		if sessionIDs[t.sessionID] {
			delete(g.transports, id)
		}
	}
	g.transportsMu.Unlock()
	for sessionID := range sessionIDs {
		if g.pivot != nil {
			g.pivot.CloseSession(sessionID)
		}
		if g.relay != nil {
			g.relay.CloseSession(sessionID)
		}
	}
}

// persistTelemetryObservation records an untrusted FRAME_TYPE_TELEMETRY payload
// as a bounded observation linked to the session's host. It is async so a
// telemetry write failure never breaks poll liveness.
func (g *Gateway) persistTelemetryObservation(sessionID string, frame *pb.Frame, payload []byte) {
	if g.store == nil || g.world == nil || len(payload) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := g.world.RecordTelemetry(ctx, worldmodel.TelemetryInput{
		SessionID: sessionID, TaskID: frame.GetHeader().GetTaskId(),
		Payload: payload, StreamID: frame.GetHeader().GetStreamId(),
		Now: g.now(), TraceID: id.New(),
	}); err != nil && g.logger != nil {
		g.logger.Warn("telemetry observation persist failed", "session_id", sessionID, "err", err)
	}
}

// serveBackhaulWS handles a WebSocket carrier frame forwarded over the edge
// backhaul. The edge terminates the outer WS and forwards each binary frame as
// an EdgeForwardRequest with Path=/v1/ws and headers X-CS-WS-Action (handshake
// or poll) plus optional X-CS-Transport. This avoids needing an HTTP Hijacker
// on the backhaul stream while preserving the exact gateway semantics.
func (g *Gateway) serveBackhaulWS(req *pb.EdgeForwardRequest) *pb.EdgeForwardResponse {
	action := strings.ToLower(strings.TrimSpace(req.GetHeaders()["X-Cs-Ws-Action"]))
	if action == "" {
		action = strings.ToLower(strings.TrimSpace(req.GetHeaders()["X-CS-WS-Action"]))
	}
	if action == "" && len(req.GetHeaders()) > 0 {
		for k, v := range req.GetHeaders() {
			if strings.EqualFold(k, "X-CS-WS-Action") {
				action = strings.ToLower(strings.TrimSpace(v))
				break
			}
		}
	}
	transportID := ""
	for k, v := range req.GetHeaders() {
		if strings.EqualFold(k, transportHeader) {
			transportID = v
			break
		}
	}
	var out []byte
	var status int
	var msg string
	switch action {
	case "", "handshake", "1":
		out, status, msg = g.processHandshake(context.Background(), req.GetBody())
	case "poll", "2":
		if transportID == "" {
			return &pb.EdgeForwardResponse{RequestId: req.GetRequestId(), Error: "missing transport"}
		}
		out, status, msg = g.processPoll(context.Background(), transportID, req.GetBody())
	default:
		status, msg = http.StatusBadRequest, "unknown ws action"
	}
	if status != http.StatusOK {
		return &pb.EdgeForwardResponse{
			RequestId: req.GetRequestId(), StatusCode: int32(status),
			Error: msg,
		}
	}
	return &pb.EdgeForwardResponse{
		RequestId: req.GetRequestId(), StatusCode: http.StatusOK, Body: out,
	}
}
