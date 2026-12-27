package edge

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/shaping"
)

// ProfileSnapshot is one active L1 profile delivered over the backhaul.
type ProfileSnapshot struct {
	ID         string
	ListenerID string
	Version    uint32
	Spec       shaping.Profile
	GateKey    []byte
}

// Forwarder is the interface the HTTP handler uses to reach the Teamserver.
// remoteBackhaul is the production implementation; tests may substitute a
// fake.
type Forwarder interface {
	Profiles() []ProfileSnapshot
	Forward(ctx context.Context, req *pb.EdgeForwardRequest) (*pb.EdgeForwardResponse, error)
	SendTelemetry(ctx context.Context, telemetry *pb.EdgeTelemetry)
	Revoked() bool
}

type remoteBackhaul struct {
	cfg    Config
	logger *slog.Logger
	conn   *grpc.ClientConn
	client pb.EdgeBackhaulServiceClient

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	sendMu   sync.Mutex
	mu       sync.RWMutex
	stream   pb.EdgeBackhaulService_ConnectClient
	profiles []ProfileSnapshot
	revoked  bool

	pendingMu sync.Mutex
	pending   map[string]chan *pb.EdgeForwardResponse
	seq       atomic.Uint64
}

func newRemoteBackhaul(cfg Config, logger *slog.Logger) (*remoteBackhaul, error) {
	if logger == nil {
		logger = slog.Default()
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(cfg.CACertPEM)) {
		return nil, errors.New("edge: invalid backhaul ca_pem")
	}
	cert, err := tls.X509KeyPair([]byte(cfg.CertificatePEM), []byte(cfg.PrivateKeyPEM))
	if err != nil {
		return nil, fmt.Errorf("edge: load backhaul client certificate: %w", err)
	}
	tlsCfg := &tls.Config{
		RootCAs:      pool,
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"h2"},
	}
	conn, err := grpc.NewClient(cfg.BackhaulAddr, grpc.WithTransportCredentials(credentials.NewTLS(tlsCfg)))
	if err != nil {
		return nil, fmt.Errorf("edge: dial backhaul: %w", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	b := &remoteBackhaul{
		cfg: cfg, logger: logger, conn: conn, client: pb.NewEdgeBackhaulServiceClient(conn),
		ctx: ctx, cancel: cancel, pending: make(map[string]chan *pb.EdgeForwardResponse),
	}
	b.wg.Add(1)
	go func() {
		defer b.wg.Done()
		b.run()
	}()
	return b, nil
}

func (b *remoteBackhaul) Close() error {
	if b == nil {
		return nil
	}
	b.cancel()
	_ = b.conn.Close()
	b.wg.Wait()
	return nil
}

func (b *remoteBackhaul) Revoked() bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.revoked
}

func (b *remoteBackhaul) Profiles() []ProfileSnapshot {
	b.mu.RLock()
	defer b.mu.RUnlock()
	out := make([]ProfileSnapshot, len(b.profiles))
	for i, p := range b.profiles {
		out[i] = p
		out[i].GateKey = append([]byte(nil), p.GateKey...)
	}
	return out
}

func (b *remoteBackhaul) run() {
	backoff := 200 * time.Millisecond
	for {
		if b.ctx.Err() != nil || b.Revoked() {
			return
		}
		stream, err := b.client.Connect(b.ctx)
		if err != nil {
			b.logger.Warn("edge backhaul connect failed", "err", err)
			select {
			case <-b.ctx.Done():
				return
			case <-time.After(backoff):
			}
			continue
		}
		b.mu.Lock()
		b.stream = stream
		b.mu.Unlock()
		hello := &pb.ConnectRequest{Body: &pb.ConnectRequest_Hello{Hello: &pb.EdgeHello{
			EdgeId: b.cfg.EdgeID, AgentVersion: "edge/0.1.0-m3",
		}}}
		if err := b.send(hello); err != nil {
			b.dropStream(stream)
			b.logger.Warn("edge backhaul hello failed", "err", err)
		} else {
			backoff = 200 * time.Millisecond
			err = b.recvLoop(stream)
			if b.ctx.Err() != nil || b.Revoked() {
				b.dropStream(stream)
				return
			}
			if err != nil {
				b.logger.Warn("edge backhaul stream ended", "err", err)
			}
		}
		b.dropStream(stream)
		select {
		case <-b.ctx.Done():
			return
		case <-time.After(backoff):
		}
		if b.Revoked() {
			return
		}
		if backoff < 2*time.Second {
			backoff *= 2
		}
	}
}

func (b *remoteBackhaul) dropStream(stream pb.EdgeBackhaulService_ConnectClient) {
	b.mu.Lock()
	if b.stream == stream {
		b.stream = nil
	}
	b.mu.Unlock()
	b.failPending(errors.New("edge: backhaul disconnected"))
}

func (b *remoteBackhaul) send(msg *pb.ConnectRequest) error {
	b.sendMu.Lock()
	defer b.sendMu.Unlock()
	b.mu.RLock()
	stream := b.stream
	b.mu.RUnlock()
	if stream == nil {
		return errors.New("edge: backhaul not connected")
	}
	return stream.Send(msg)
}

func (b *remoteBackhaul) failPending(err error) {
	b.pendingMu.Lock()
	defer b.pendingMu.Unlock()
	for id, ch := range b.pending {
		select {
		case ch <- &pb.EdgeForwardResponse{RequestId: id, Error: err.Error()}:
		default:
		}
		delete(b.pending, id)
	}
}

func (b *remoteBackhaul) recvLoop(stream pb.EdgeBackhaulService_ConnectClient) error {
	for {
		resp, err := stream.Recv()
		if err != nil {
			return err
		}
		switch body := resp.Body.(type) {
		case *pb.ConnectResponse_HelloAck:
			b.logger.Info("edge backhaul established", "edge_id", body.HelloAck.GetEdgeId())
		case *pb.ConnectResponse_ProfileUpdate:
			b.applyProfiles(body.ProfileUpdate.GetProfiles())
		case *pb.ConnectResponse_ForwardResponse:
			b.deliver(body.ForwardResponse)
		case *pb.ConnectResponse_Revoked:
			b.mu.Lock()
			b.revoked = true
			b.mu.Unlock()
			b.failPending(fmt.Errorf("edge: revoked: %s", body.Revoked.GetReason()))
			b.logger.Warn("edge revoked by teamserver", "reason", body.Revoked.GetReason())
			b.cancel()
			return nil
		}
	}
}

func (b *remoteBackhaul) deliver(resp *pb.EdgeForwardResponse) {
	if resp == nil {
		return
	}
	b.pendingMu.Lock()
	ch := b.pending[resp.GetRequestId()]
	delete(b.pending, resp.GetRequestId())
	b.pendingMu.Unlock()
	if ch != nil {
		select {
		case ch <- resp:
		default:
		}
	}
}

func (b *remoteBackhaul) applyProfiles(profiles []*pb.EdgeProfile) {
	next := make([]ProfileSnapshot, 0, len(profiles))
	for _, p := range profiles {
		spec, err := shaping.Parse([]byte(p.GetSpecJson()))
		if err != nil {
			b.logger.Warn("ignoring invalid shaping profile", "profile_id", p.GetProfileId(),
				"version", p.GetVersion(), "err", err)
			continue
		}
		next = append(next, ProfileSnapshot{
			ID: p.GetProfileId(), ListenerID: p.GetListenerId(), Version: p.GetVersion(),
			Spec: spec, GateKey: append([]byte(nil), p.GetGateKey()...),
		})
	}
	b.mu.Lock()
	b.profiles = next
	b.mu.Unlock()
	b.logger.Info("edge profiles updated", "count", len(next))
}

func (b *remoteBackhaul) newRequestID() string {
	var nonce [6]byte
	_, _ = rand.Read(nonce[:])
	return fmt.Sprintf("%d-%s", b.seq.Add(1), hex.EncodeToString(nonce[:]))
}

func (b *remoteBackhaul) Forward(ctx context.Context, req *pb.EdgeForwardRequest) (*pb.EdgeForwardResponse, error) {
	if b.Revoked() {
		return nil, errors.New("edge: revoked")
	}
	if req.GetRequestId() == "" {
		req.RequestId = b.newRequestID()
	}
	ch := make(chan *pb.EdgeForwardResponse, 1)
	b.pendingMu.Lock()
	b.pending[req.GetRequestId()] = ch
	b.pendingMu.Unlock()
	defer func() {
		b.pendingMu.Lock()
		delete(b.pending, req.GetRequestId())
		b.pendingMu.Unlock()
	}()
	callCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := b.send(&pb.ConnectRequest{Body: &pb.ConnectRequest_Forward{Forward: req}}); err != nil {
		return nil, err
	}
	select {
	case <-callCtx.Done():
		return nil, callCtx.Err()
	case resp := <-ch:
		if resp == nil {
			return nil, errors.New("edge: empty forward response")
		}
		if resp.GetError() != "" {
			return nil, errors.New(resp.GetError())
		}
		return resp, nil
	}
}

func (b *remoteBackhaul) SendTelemetry(ctx context.Context, telemetry *pb.EdgeTelemetry) {
	if telemetry == nil || b.Revoked() {
		return
	}
	telemetry.ObservedAt = nil
	_ = b.send(&pb.ConnectRequest{Body: &pb.ConnectRequest_Telemetry{Telemetry: telemetry}})
}
