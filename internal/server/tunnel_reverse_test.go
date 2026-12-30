package server

import (
	"context"
	"io"
	"testing"
	"time"

	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/proto"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

type fakeTunnelServerStream struct {
	ctx    context.Context
	recvCh chan *pb.TunnelRequest
	sendCh chan *pb.TunnelResponse
}

func (s *fakeTunnelServerStream) Send(resp *pb.TunnelResponse) error {
	select {
	case s.sendCh <- resp:
		return nil
	case <-s.ctx.Done():
		return s.ctx.Err()
	}
}

func (s *fakeTunnelServerStream) Recv() (*pb.TunnelRequest, error) {
	select {
	case req, ok := <-s.recvCh:
		if !ok {
			return nil, io.EOF
		}
		return req, nil
	case <-s.ctx.Done():
		return nil, s.ctx.Err()
	}
}

func (s *fakeTunnelServerStream) SetHeader(metadata.MD) error  { return nil }
func (s *fakeTunnelServerStream) SendHeader(metadata.MD) error { return nil }
func (s *fakeTunnelServerStream) SetTrailer(metadata.MD)       {}
func (s *fakeTunnelServerStream) Context() context.Context     { return s.ctx }
func (s *fakeTunnelServerStream) SendMsg(any) error            { return nil }
func (s *fakeTunnelServerStream) RecvMsg(any) error            { return nil }

func nextTunnelResponse(t *testing.T, ch <-chan *pb.TunnelResponse) *pb.TunnelResponse {
	t.Helper()
	select {
	case resp := <-ch:
		return resp
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for TunnelResponse")
		return nil
	}
}

func waitPivotOutbound(t *testing.T, ctrl *ControlServer, sessionID string, match func(*pb.Frame, *pb.PivotMessage) bool) (*pb.Frame, *pb.PivotMessage) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		for _, f := range ctrl.app.pivot.DrainOutbound(sessionID, 64, 1<<20) {
			var msg pb.PivotMessage
			if err := proto.Unmarshal(f.GetPayload(), &msg); err != nil {
				t.Fatal(err)
			}
			if match(f, &msg) {
				return f, &msg
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("timed out waiting for pivot outbound frame")
	return nil, nil
}

func feedPivotFrame(t *testing.T, ctrl *ControlServer, sessionID string, streamID uint32, msg *pb.PivotMessage) {
	t.Helper()
	raw, err := proto.Marshal(msg)
	if err != nil {
		t.Fatal(err)
	}
	if err := ctrl.app.pivot.HandleFrame(sessionID, &pb.Frame{
		Header: &pb.FrameHeader{Version: 1, Type: pb.FrameType_FRAME_TYPE_PIVOT,
			Priority: pb.FramePriority_FRAME_PRIORITY_PIVOT, StreamId: uint64(streamID)},
		Payload: raw,
	}); err != nil {
		t.Fatal(err)
	}
}

func TestTunnelReverseMultiplexesAcceptedStreams(t *testing.T) {
	env := newWebTestEnv(t)
	ctrl := NewControlServer(env.app)
	token, _ := env.app.tokens.Issue("tunnel-op", time.Hour)
	ctx, cancel := context.WithCancel(metadata.NewIncomingContext(context.Background(),
		metadata.Pairs("authorization", "Bearer "+token)))
	defer cancel()
	stream := &fakeTunnelServerStream{
		ctx: ctx, recvCh: make(chan *pb.TunnelRequest, 16), sendCh: make(chan *pb.TunnelResponse, 16),
	}
	errCh := make(chan error, 1)
	go func() { errCh <- ctrl.Tunnel(stream) }()

	stream.recvCh <- &pb.TunnelRequest{Body: &pb.TunnelRequest_Open{Open: &pb.TunnelOpen{
		SessionId: "sess-rev", Reverse: true, BindHost: "127.0.0.1", BindPort: 19000,
	}}}
	frame, msg := waitPivotOutbound(t, ctrl, "sess-rev", func(_ *pb.Frame, m *pb.PivotMessage) bool {
		return m.GetOpen() != nil
	})
	controlID := uint32(frame.GetHeader().GetStreamId())
	open := msg.GetOpen()
	if open.GetProtocol() != "reverse" || open.GetHost() != "127.0.0.1" || open.GetPort() != 19000 {
		t.Fatalf("PivotOpen = %+v", open)
	}
	feedPivotFrame(t, ctrl, "sess-rev", controlID, &pb.PivotMessage{Body: &pb.PivotMessage_OpenResult{
		OpenResult: &pb.PivotOpenResult{Ok: true},
	}})
	first := nextTunnelResponse(t, stream.sendCh)
	if o := first.GetOpen(); o == nil || !o.GetOk() || o.GetAccepted() {
		t.Fatalf("listener open ack = %+v", first)
	}

	// Implant accepts a target-side connection on even stream id 2.
	const acceptedID = 2
	feedPivotFrame(t, ctrl, "sess-rev", acceptedID, &pb.PivotMessage{Body: &pb.PivotMessage_OpenResult{
		OpenResult: &pb.PivotOpenResult{Ok: true, ParentStreamId: controlID, Peer: "192.0.2.10:51000"},
	}})
	accepted := nextTunnelResponse(t, stream.sendCh)
	ao := accepted.GetOpen()
	if ao == nil || !ao.GetAccepted() || !ao.GetOk() || ao.GetStreamId() != acceptedID || ao.GetPeer() != "192.0.2.10:51000" {
		t.Fatalf("accepted event = %+v", accepted)
	}

	// Implant -> operator data plus flow-control credit return.
	feedPivotFrame(t, ctrl, "sess-rev", acceptedID, &pb.PivotMessage{Body: &pb.PivotMessage_Data{
		Data: &pb.PivotData{Data: []byte("from-implant")},
	}})
	resp := nextTunnelResponse(t, stream.sendCh)
	if d := resp.GetData(); d == nil || d.GetStreamId() != acceptedID || string(d.GetData()) != "from-implant" {
		t.Fatalf("data response = %+v", resp)
	}
	_, credit := waitPivotOutbound(t, ctrl, "sess-rev", func(f *pb.Frame, m *pb.PivotMessage) bool {
		return m.GetCredit() != nil && f.GetHeader().GetStreamId() == acceptedID
	})
	if credit.GetCredit().GetCreditBytes() != uint32(len("from-implant")) {
		t.Fatalf("credit = %+v", credit.GetCredit())
	}

	// Operator -> implant data with stream id multiplexing.
	stream.recvCh <- &pb.TunnelRequest{Body: &pb.TunnelRequest_Data{Data: &pb.TunnelData{
		StreamId: acceptedID, Data: []byte("to-implant"),
	}}}
	_, dataMsg := waitPivotOutbound(t, ctrl, "sess-rev", func(f *pb.Frame, m *pb.PivotMessage) bool {
		return m.GetData() != nil && f.GetHeader().GetStreamId() == acceptedID
	})
	if string(dataMsg.GetData().GetData()) != "to-implant" {
		t.Fatalf("pivot data = %q", dataMsg.GetData().GetData())
	}

	// Implant closes the accepted stream -> operator gets a stream-scoped close.
	feedPivotFrame(t, ctrl, "sess-rev", acceptedID, &pb.PivotMessage{Body: &pb.PivotMessage_Close{
		Close: &pb.PivotClose{HalfClose: true},
	}})
	closed := nextTunnelResponse(t, stream.sendCh)
	if c := closed.GetClose(); c == nil || c.GetStreamId() != acceptedID || c.GetIsReset() {
		t.Fatalf("close response = %+v", closed)
	}
	// Operator half-closes another send on a closed stream (ignored) and then
	// closes the RPC cleanly.
	close(stream.recvCh)
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("Tunnel returned err=%v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Tunnel did not return after client EOF")
	}
}
