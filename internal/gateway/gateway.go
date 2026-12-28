// Package gateway terminates the implant-facing HTTP/1.1 carrier, performs
// Noise_IK handshakes and multiplexes encrypted frame bundles.
package gateway

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"time"

	"github.com/flynn/noise"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/id"
	"github.com/cyberstrike/cyberstrike/internal/noisechan"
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
	mu              sync.Mutex
	sessionID       string
	listenerID      string
	lastEndpointGen uint32
	recv            *noise.CipherState
	send            *noise.CipherState
	lastRecvSeq     uint64
	nextSendSeq     uint64
	lastSeen        time.Time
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
	serverKey    noise.DHKey
	transportsMu sync.RWMutex
	transports   map[string]*transport
	logger       *slog.Logger
	now          func() time.Time
}

func New(s *store.Store, w *worldmodel.Service, t *task.Engine, serverKey noise.DHKey, pivotManager *pivot.Manager, blobHandler BlobHandler, logger *slog.Logger) *Gateway {
	if logger == nil {
		logger = slog.Default()
	}
	g := &Gateway{
		store: s, world: w, tasks: t, serverKey: serverKey, pivot: pivotManager,
		blobHandler: blobHandler,
		transports:  make(map[string]*transport), logger: logger,
		now: func() time.Time { return time.Now().UTC() },
	}
	g.relay = pivot.NewRelayManager(g.serveRelayedHTTP)
	return g
}

// serveRelayedHTTP executes a child's relayed HTTP carrier request against
// this same gateway handler. The child's L2 Noise envelope is already intact
// inside the request body; Teamserver performs the child's real handshake/poll
// while only the parent's L2 channel carried the RELAY frame.
func (g *Gateway) serveRelayedHTTP(parentSessionID string, req *pb.RelayHTTPRequest) *pb.RelayHTTPResponse {
	resp := &pb.RelayHTTPResponse{RequestId: req.GetRequestId()}
	defer func() {
		if r := recover(); r != nil {
			resp.StatusCode = http.StatusInternalServerError
			resp.Error = fmt.Sprintf("relay handler panic: %v", r)
		}
	}()
	if len(req.GetBody()) > maxBodyBytes {
		resp.StatusCode = http.StatusRequestEntityTooLarge
		resp.Error = "relayed body too large"
		return resp
	}
	path := strings.TrimSpace(req.GetPath())
	if path == "" || !strings.HasPrefix(path, "/") {
		path = "/" + path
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
	hreq = hreq.WithContext(context.WithValue(hreq.Context(), relayParentContextKey{}, parentSessionID))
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

func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/v1/handshake":
		g.handleHandshake(w, r)
	case "/v1/poll":
		g.handlePoll(w, r)
	default:
		http.NotFound(w, r)
	}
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
	var hsMsg pb.HandshakeMessage
	if err := proto.Unmarshal(body, &hsMsg); err != nil {
		http.Error(w, "bad handshake message", http.StatusBadRequest)
		return
	}

	hs, err := noisechan.NewResponder(g.serverKey)
	if err != nil {
		http.Error(w, "handshake init failed", http.StatusInternalServerError)
		return
	}
	plain, _, _, err := hs.ReadMessage(nil, hsMsg.GetNoiseMessage())
	if err != nil {
		http.Error(w, "handshake rejected", http.StatusUnauthorized)
		return
	}
	peerStatic := hs.PeerStatic()
	if len(peerStatic) == 0 {
		http.Error(w, "missing initiator key", http.StatusUnauthorized)
		return
	}

	var implantUUID, listenerID, status string
	err = g.store.DB().QueryRowContext(r.Context(), `
SELECT implant_uuid, listener_id, status FROM implants WHERE static_public_key = ?`,
		peerStatic).Scan(&implantUUID, &listenerID, &status)
	if errors.Is(err, sql.ErrNoRows) || status != "ACTIVE" {
		http.Error(w, "unknown implant", http.StatusForbidden)
		return
	}
	if err != nil {
		http.Error(w, "lookup failed", http.StatusInternalServerError)
		return
	}

	var report pb.CheckinReport
	if err := proto.Unmarshal(plain, &report); err != nil {
		http.Error(w, "bad check-in report", http.StatusBadRequest)
		return
	}
	if report.GetImplantUuid() == "" {
		report.ImplantUuid = implantUUID
	}
	if report.GetImplantUuid() != implantUUID {
		http.Error(w, "identity mismatch", http.StatusForbidden)
		return
	}
	if report.GetSleepSec() == 0 {
		report.SleepSec = 1
	}
	if report.GetJitterPct() == 0 {
		report.JitterPct = 10
	}

	var vrfID, allowedCIDRs string
	var listenerStatus string
	err = g.store.DB().QueryRowContext(r.Context(), `
SELECT vrf_id, allowed_cidrs_json, status FROM listeners WHERE listener_id = ?`, listenerID).
		Scan(&vrfID, &allowedCIDRs, &listenerStatus)
	if errors.Is(err, sql.ErrNoRows) || listenerStatus != "ACTIVE" {
		http.Error(w, "listener unavailable", http.StatusForbidden)
		return
	}
	if err != nil {
		http.Error(w, "listener lookup failed", http.StatusInternalServerError)
		return
	}
	_ = allowedCIDRs // scope is enforced at task submission; kept here for later policy use

	traceID := id.New()
	sessionID, err := g.world.RegisterCheckin(r.Context(), worldmodel.CheckinInput{
		TraceID: traceID, ListenerID: listenerID, VRFID: vrfID,
		ImplantUUID: implantUUID, ParentSessionID: relayParentFromContext(r.Context()),
		Report: &report, Now: g.now(),
	})
	if err != nil {
		g.logger.Error("check-in registration failed", "trace_id", traceID, "err", err)
		http.Error(w, "check-in failed", http.StatusInternalServerError)
		return
	}
	transportID := id.Random(24)
	ack := &pb.CheckinAck{
		SessionId: sessionID, TransportId: transportID,
		SleepSec: report.GetSleepSec(), JitterPct: report.GetJitterPct(),
		ServerTime: timestamppb.New(g.now()), PolicyVersion: 1,
	}
	ackBytes, err := proto.Marshal(ack)
	if err != nil {
		http.Error(w, "ack encode failed", http.StatusInternalServerError)
		return
	}
	msg2, recvCS, sendCS, err := hs.WriteMessage(nil, ackBytes)
	if err != nil || recvCS == nil || sendCS == nil {
		http.Error(w, "handshake finish failed", http.StatusInternalServerError)
		return
	}
	g.transportsMu.Lock()
	g.transports[transportID] = &transport{
		sessionID: sessionID, listenerID: listenerID, recv: recvCS, send: sendCS,
		lastRecvSeq: 0, nextSendSeq: 1, lastSeen: g.now(),
	}
	g.transportsMu.Unlock()

	resp, err := proto.Marshal(&pb.HandshakeMessage{NoiseMessage: msg2, KeyEpoch: 1})
	if err != nil {
		http.Error(w, "response encode failed", http.StatusInternalServerError)
		return
	}
	g.logger.Info("session check-in", "trace_id", traceID, "session_id", sessionID,
		"implant_uuid", implantUUID, "listener_id", listenerID, "vrf_id", vrfID)
	w.Header().Set("Content-Type", contentTypeProtobuf)
	_, _ = w.Write(resp)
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
	g.transportsMu.RLock()
	t := g.transports[transportID]
	g.transportsMu.RUnlock()
	if t == nil {
		http.Error(w, "unknown transport", http.StatusUnauthorized)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	if err != nil {
		http.Error(w, "body too large", http.StatusRequestEntityTooLarge)
		return
	}
	var env pb.SealedEnvelope
	if err := proto.Unmarshal(body, &env); err != nil {
		http.Error(w, "bad envelope", http.StatusBadRequest)
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	if env.GetSequence() <= t.lastRecvSeq {
		http.Error(w, "replay rejected", http.StatusConflict)
		return
	}
	plain, err := noisechan.Open(t.recv, env.GetSequence(), env.GetCiphertext())
	if err != nil {
		http.Error(w, "decrypt failed", http.StatusBadRequest)
		return
	}
	t.lastRecvSeq = env.GetSequence()
	t.lastSeen = g.now()

	bundle, err := wire.DecodeFrameBundle(plain)
	if err != nil {
		http.Error(w, "bad frame bundle", http.StatusBadRequest)
		return
	}

	var results []*pb.TaskResult
	var blobReplies []*pb.ControlMessage
	for _, frame := range bundle.GetFrames() {
		switch frame.GetHeader().GetType() {
		case pb.FrameType_FRAME_TYPE_CONTROL:
			var cm pb.ControlMessage
			if err := proto.Unmarshal(frame.GetPayload(), &cm); err != nil {
				http.Error(w, "bad control frame", http.StatusBadRequest)
				return
			}
			if hb := cm.GetHeartbeat(); hb != nil && hb.GetSessionId() != "" && hb.GetSessionId() != t.sessionID {
				http.Error(w, "session mismatch", http.StatusForbidden)
				return
			}
			if tc := cm.GetTaskCancelled(); tc != nil {
				if err := g.tasks.HandleTaskCancelled(r.Context(), t.sessionID, tc); err != nil {
					g.logger.Error("task cancelled handling failed", "session_id", t.sessionID, "err", err)
					http.Error(w, "cancel handling failed", http.StatusInternalServerError)
					return
				}
			}
			if rr := cm.GetTaskStateReply(); rr != nil {
				if err := g.tasks.HandleTaskStateReply(r.Context(), t.sessionID, rr); err != nil {
					g.logger.Error("task state reply handling failed", "session_id", t.sessionID, "err", err)
					http.Error(w, "state reply handling failed", http.StatusInternalServerError)
					return
				}
			}
			if reply := g.handleBlobControl(r.Context(), t.sessionID, &cm); reply != nil {
				blobReplies = append(blobReplies, reply)
			}
		case pb.FrameType_FRAME_TYPE_TASK:
			var res pb.TaskResult
			if err := proto.Unmarshal(frame.GetPayload(), &res); err != nil {
				http.Error(w, "bad task result frame", http.StatusBadRequest)
				return
			}
			results = append(results, &res)
		case pb.FrameType_FRAME_TYPE_BLOB:
			if err := g.handleBlobChunkFrame(r.Context(), t.sessionID, frame); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
		case pb.FrameType_FRAME_TYPE_PIVOT:
			if err := g.pivot.HandleFrame(t.sessionID, frame); err != nil {
				g.logger.Warn("pivot frame rejected", "session_id", t.sessionID, "err", err)
			}
		case pb.FrameType_FRAME_TYPE_RELAY:
			if err := g.relay.HandleFrame(t.sessionID, frame); err != nil {
				g.logger.Warn("relay frame rejected", "session_id", t.sessionID, "err", err)
			}
		default:
			// Telemetry frames are defined by the contract but not consumed by
			// the manual walking skeleton yet.
		}
	}
	if g.blobHandler != nil {
		blobReplies = append(blobReplies, g.blobHandler.DrainAcks(t.sessionID)...)
	}

	if err := g.tasks.HandleResults(r.Context(), t.sessionID, results); err != nil {
		g.logger.Error("task result handling failed", "session_id", t.sessionID, "err", err)
		http.Error(w, "result handling failed", http.StatusInternalServerError)
		return
	}
	now := g.now()
	touch, err := g.tasks.TouchSession(r.Context(), t.sessionID, now)
	if err != nil {
		g.logger.Error("heartbeat update failed", "session_id", t.sessionID, "err", err)
		http.Error(w, "heartbeat failed", http.StatusInternalServerError)
		return
	}
	var dispatches []*pb.TaskDispatch
	if !touch.Resumed {
		if err := g.tasks.ProbeOverdue(r.Context(), t.sessionID, now); err != nil {
			g.logger.Warn("probe overdue scan failed", "session_id", t.sessionID, "err", err)
		}
		dispatches, err = g.tasks.DispatchForSession(r.Context(), t.sessionID)
		if err != nil {
			g.logger.Error("task dispatch failed", "session_id", t.sessionID, "err", err)
			http.Error(w, "dispatch failed", http.StatusInternalServerError)
			return
		}
	}
	pivotFrames := g.pivot.DrainOutbound(t.sessionID, 32, 256<<10)
	relayFrames := g.relay.DrainOutbound(t.sessionID, 32, 256<<10)
	pivotFrames = append(pivotFrames, relayFrames...)
	endpointFrame, err := g.endpointUpdateFrame(r.Context(), t)
	if err != nil {
		g.logger.Warn("endpoint update lookup failed", "session_id", t.sessionID, "err", err)
	}
	controlFrames, err := g.drainControlOutbox(r.Context(), t.sessionID, now)
	if err != nil {
		g.logger.Error("control outbox drain failed", "session_id", t.sessionID, "err", err)
		http.Error(w, "control outbox failed", http.StatusInternalServerError)
		return
	}
	extraFrames := make([]*pb.Frame, 0, 1+len(controlFrames)+len(blobReplies))
	if endpointFrame != nil {
		extraFrames = append(extraFrames, endpointFrame)
	}
	extraFrames = append(extraFrames, controlFrames...)
	for i, cm := range blobReplies {
		payload, err := wire.MarshalDeterministic(cm)
		if err != nil {
			continue
		}
		extraFrames = append(extraFrames, &pb.Frame{
			Header: &pb.FrameHeader{
				Version: wire.FrameVersion, Type: pb.FrameType_FRAME_TYPE_CONTROL,
				Priority: pb.FramePriority_FRAME_PRIORITY_P0, Sequence: uint64(200 + i),
				PayloadSize: uint32(len(payload)),
			},
			Payload: payload,
		})
	}
	respBundle, err := buildDispatchBundle(dispatches, pivotFrames, extraFrames...)
	if err != nil {
		http.Error(w, "dispatch encode failed", http.StatusInternalServerError)
		return
	}
	plainResp, err := wire.EncodeFrameBundle(respBundle)
	if err != nil {
		http.Error(w, "bundle encode failed", http.StatusInternalServerError)
		return
	}
	sendSeq := t.nextSendSeq
	t.nextSendSeq++
	ct, err := noisechan.Seal(t.send, sendSeq, plainResp)
	if err != nil {
		http.Error(w, "seal failed", http.StatusInternalServerError)
		return
	}
	out, err := proto.Marshal(&pb.SealedEnvelope{KeyEpoch: 1, Sequence: sendSeq, Ciphertext: ct})
	if err != nil {
		http.Error(w, "envelope encode failed", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", contentTypeProtobuf)
	_, _ = w.Write(out)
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
	defer g.transportsMu.Unlock()
	for id, t := range g.transports {
		if sessionIDs[t.sessionID] {
			delete(g.transports, id)
		}
	}
}
