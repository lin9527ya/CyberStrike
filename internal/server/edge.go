package server

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/pki"
)

type edgeConn struct {
	edgeID string
	stream pb.EdgeBackhaulService_ConnectServer
	ctx    context.Context
	cancel context.CancelFunc
	sendMu sync.Mutex
	wg     sync.WaitGroup
	sem    chan struct{}
	once   sync.Once
}

func (c *edgeConn) send(msg *pb.ConnectResponse) error {
	c.sendMu.Lock()
	defer c.sendMu.Unlock()
	return c.stream.Send(msg)
}

func (c *edgeConn) close() {
	c.once.Do(func() { c.cancel() })
}

// edgeHub implements the outbound mTLS backhaul. It never decrypts L2: the
// only paths it forwards are handshake and poll envelopes to the gateway.
type edgeHub struct {
	pb.UnimplementedEdgeBackhaulServiceServer
	app    *App
	logger interface {
		Info(msg string, args ...any)
		Warn(msg string, args ...any)
		Error(msg string, args ...any)
	}
	mu         sync.Mutex
	conns      map[string]*edgeConn
	pushMu     sync.Mutex
	generation atomic.Uint32
}

func newEdgeHub(app *App) *edgeHub {
	return &edgeHub{app: app, logger: app.logger, conns: make(map[string]*edgeConn), generation: atomic.Uint32{}}
}

func edgeIDFromPeer(ctx context.Context) (string, error) {
	p, ok := peer.FromContext(ctx)
	if !ok {
		return "", errors.New("missing peer info")
	}
	tlsInfo, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok || len(tlsInfo.State.PeerCertificates) == 0 {
		return "", errors.New("missing mTLS client certificate")
	}
	leaf := tlsInfo.State.PeerCertificates[0]
	role, ok := pki.RoleFromCertificate(leaf)
	if !ok || role != pki.RoleEdge {
		return "", errors.New("certificate does not carry edge role")
	}
	if leaf.Subject.CommonName == "" {
		return "", errors.New("certificate missing edge id")
	}
	return leaf.Subject.CommonName, nil
}

func (h *edgeHub) Connect(stream pb.EdgeBackhaulService_ConnectServer) error {
	ctx, cancel := context.WithCancel(stream.Context())
	defer cancel()
	edgeID, err := edgeIDFromPeer(ctx)
	if err != nil {
		return status.Error(codes.PermissionDenied, err.Error())
	}
	first, err := stream.Recv()
	if err != nil {
		return err
	}
	hello := first.GetHello()
	if hello == nil {
		return status.Error(codes.InvalidArgument, "first message must be EdgeHello")
	}
	if hello.GetEdgeId() != edgeID {
		return status.Error(codes.PermissionDenied, "hello edge_id does not match certificate identity")
	}
	var nodeStatus string
	err = h.app.store.DB().QueryRowContext(ctx, `SELECT status FROM edge_nodes WHERE edge_id = ?`, edgeID).Scan(&nodeStatus)
	if errors.Is(err, sql.ErrNoRows) || nodeStatus != "ACTIVE" {
		return status.Error(codes.PermissionDenied, "edge node is unknown or revoked")
	}
	if err != nil {
		return status.Error(codes.Internal, err.Error())
	}

	conn := &edgeConn{edgeID: edgeID, stream: stream, ctx: ctx, cancel: cancel, sem: make(chan struct{}, 64)}
	h.mu.Lock()
	old := h.conns[edgeID]
	h.conns[edgeID] = conn
	h.mu.Unlock()
	if old != nil {
		old.close()
	}
	defer func() {
		h.mu.Lock()
		if h.conns[edgeID] == conn {
			delete(h.conns, edgeID)
		}
		h.mu.Unlock()
		conn.wg.Wait()
		conn.close()
	}()

	now := time.Now().UTC()
	_ = h.app.store.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE edge_nodes SET last_seen_at = ? WHERE edge_id = ?`, now.UnixMilli(), edgeID)
		return err
	})
	h.logger.Info("edge backhaul connected", "edge_id", edgeID)
	defer h.logger.Info("edge backhaul disconnected", "edge_id", edgeID)

	if err := conn.send(&pb.ConnectResponse{Body: &pb.ConnectResponse_HelloAck{HelloAck: &pb.EdgeHelloAck{
		EdgeId: edgeID, ServerTime: timestamppb.New(now), ProfileGeneration: h.generation.Load(),
	}}}); err != nil {
		return err
	}
	if err := h.pushTo(ctx, conn); err != nil {
		return err
	}

	for {
		msg, err := stream.Recv()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		switch body := msg.Body.(type) {
		case *pb.ConnectRequest_Forward:
			req := body.Forward
			select {
			case conn.sem <- struct{}{}:
				conn.wg.Add(1)
				go func() {
					defer conn.wg.Done()
					defer func() { <-conn.sem }()
					resp := h.forward(ctx, req)
					_ = conn.send(&pb.ConnectResponse{Body: &pb.ConnectResponse_ForwardResponse{ForwardResponse: resp}})
				}()
			default:
				_ = conn.send(&pb.ConnectResponse{Body: &pb.ConnectResponse_ForwardResponse{ForwardResponse: &pb.EdgeForwardResponse{
					RequestId: req.GetRequestId(), Error: "too many in-flight requests",
				}}})
			}
		case *pb.ConnectRequest_Telemetry:
			h.recordTelemetry(ctx, edgeID, body.Telemetry)
		case *pb.ConnectRequest_Hello:
			// Repeated hello is harmless.
		}
	}
}

func (h *edgeHub) forward(ctx context.Context, req *pb.EdgeForwardRequest) *pb.EdgeForwardResponse {
	fail := func(msg string) *pb.EdgeForwardResponse {
		return &pb.EdgeForwardResponse{RequestId: req.GetRequestId(), Error: msg}
	}
	path := req.GetPath()
	if path != "/v1/handshake" && path != "/v1/poll" && path != "/v1/ws" && path != "/v1/doh" && !strings.HasPrefix(path, "/oob/") {
		return fail("backhaul only accepts L2 envelope, DoH or OOB paths")
	}
	if len(req.GetBody()) > 4<<20 {
		return fail("body too large")
	}
	method := req.GetMethod()
	if method == "" {
		method = http.MethodPost
	}
	var body io.Reader = bytes.NewReader(req.GetBody())
	if method == http.MethodGet {
		body = nil
	}
	// OOB bearer tokens are carried in Authorization; execute against the
	// in-process gateway handler.
	httpReq := httptest.NewRequestWithContext(ctx, method, path, body)
	if path == "/oob/" {
		httpReq.URL.Path = "/oob/"
		// Preserve the concrete OOB path and query. httptest.NewRequest has
		// already parsed it; make sure the raw path is present for routing.
		httpReq.URL.RawPath = req.GetPath()
	}
	if req.GetRemoteAddr() != "" {
		httpReq.RemoteAddr = req.GetRemoteAddr()
	} else {
		httpReq.RemoteAddr = "edge:0"
	}
	for k, v := range req.GetHeaders() {
		if strings.EqualFold(k, "Host") {
			httpReq.Host = v
			continue
		}
		httpReq.Header.Set(k, v)
	}
	if path == "/v1/ws" {
		httpReq.Header.Set("X-CS-Backhaul-WS", "1")
	}
	rec := httptest.NewRecorder()
	h.app.gateway.ServeHTTP(rec, httpReq)
	headers := make(map[string]string, len(rec.Header()))
	for k, vals := range rec.Header() {
		if len(vals) > 0 {
			headers[k] = vals[0]
		}
	}
	code := rec.Code
	if code == 0 {
		code = http.StatusOK
	}
	return &pb.EdgeForwardResponse{
		RequestId: req.GetRequestId(), StatusCode: int32(code), Headers: headers, Body: rec.Body.Bytes(),
	}
}

func (h *edgeHub) recordTelemetry(ctx context.Context, edgeID string, t *pb.EdgeTelemetry) {
	if t == nil {
		return
	}
	raw, err := protojson.Marshal(t)
	if err != nil {
		return
	}
	now := time.Now().UTC().UnixMilli()
	_ = h.app.store.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE edge_nodes SET last_seen_at = ?, telemetry_json = ? WHERE edge_id = ?`,
			now, string(raw), edgeID); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `
INSERT INTO edge_telemetry (edge_id, telemetry_json, updated_at) VALUES (?, ?, ?)
ON CONFLICT(edge_id) DO UPDATE SET telemetry_json = excluded.telemetry_json, updated_at = excluded.updated_at`,
			edgeID, string(raw), now)
		return err
	})
}

func (h *edgeHub) loadActiveProfiles(ctx context.Context) ([]*pb.EdgeProfile, error) {
	rows, err := h.app.store.DB().QueryContext(ctx, `
SELECT p.profile_id, p.listener_id, p.version, p.spec_json, l.edge_gate_key, p.updated_at
FROM shaping_profiles p JOIN listeners l ON l.listener_id = p.listener_id
WHERE p.active = 1
ORDER BY p.listener_id, p.profile_id, p.version DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*pb.EdgeProfile
	for rows.Next() {
		var profileID, listenerID, spec string
		var version uint32
		var gateKey []byte
		var updatedMS int64
		if err := rows.Scan(&profileID, &listenerID, &version, &spec, &gateKey, &updatedMS); err != nil {
			return nil, err
		}
		out = append(out, &pb.EdgeProfile{
			ProfileId: profileID, ListenerId: listenerID, Version: version,
			SpecJson: spec, GateKey: append([]byte(nil), gateKey...),
			UpdatedAt: timestamppb.New(time.UnixMilli(updatedMS).UTC()),
		})
	}
	return out, rows.Err()
}

func (h *edgeHub) pushTo(ctx context.Context, conn *edgeConn) error {
	profiles, err := h.loadActiveProfiles(ctx)
	if err != nil {
		return err
	}
	return conn.send(&pb.ConnectResponse{Body: &pb.ConnectResponse_ProfileUpdate{ProfileUpdate: &pb.EdgeProfileUpdate{
		Profiles: profiles, Generation: h.generation.Load(),
	}}})
}

// PushProfiles broadcasts the current active shaping profiles to every
// connected edge. It is called after PublishShapingProfile.
func (h *edgeHub) PushProfiles() error {
	h.pushMu.Lock()
	defer h.pushMu.Unlock()
	gen := h.generation.Add(1)
	profiles, err := h.loadActiveProfiles(context.Background())
	if err != nil {
		return err
	}
	msg := &pb.ConnectResponse{Body: &pb.ConnectResponse_ProfileUpdate{ProfileUpdate: &pb.EdgeProfileUpdate{
		Profiles: profiles, Generation: gen,
	}}}
	h.mu.Lock()
	conns := make([]*edgeConn, 0, len(h.conns))
	for _, c := range h.conns {
		conns = append(conns, c)
	}
	h.mu.Unlock()
	for _, c := range conns {
		if err := c.send(msg); err != nil {
			c.close()
		}
	}
	return nil
}

// Revoke disconnects an edge's active backhaul immediately after delivering
// the revocation notice.
func (h *edgeHub) Revoke(edgeID string) {
	h.mu.Lock()
	conn := h.conns[edgeID]
	h.mu.Unlock()
	if conn == nil {
		return
	}
	_ = conn.send(&pb.ConnectResponse{Body: &pb.ConnectResponse_Revoked{Revoked: &pb.EdgeRevoked{
		Reason: "edge certificate revoked by operator",
	}}})
	go func() {
		time.Sleep(20 * time.Millisecond)
		conn.close()
	}()
}
