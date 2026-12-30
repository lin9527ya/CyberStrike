package pivot

import (
	"context"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

func pivotFrame(t *testing.T, streamID uint32, msg *pb.PivotMessage) *pb.Frame {
	t.Helper()
	raw, err := proto.Marshal(msg)
	if err != nil {
		t.Fatal(err)
	}
	return &pb.Frame{
		Header: &pb.FrameHeader{
			Version: 1, Type: pb.FrameType_FRAME_TYPE_PIVOT,
			Priority: pb.FramePriority_FRAME_PRIORITY_PIVOT, StreamId: uint64(streamID),
		},
		Payload: raw,
	}
}

func TestReverseListenerAcceptsInboundStreams(t *testing.T) {
	m := NewManager(nil)
	ctx := context.Background()
	listener, err := m.OpenReverse(ctx, "sess-rev", "127.0.0.1", 18443)
	if err != nil {
		t.Fatalf("OpenReverse: %v", err)
	}
	defer listener.Close()

	frames := m.DrainOutbound("sess-rev", 10, 1<<20)
	if len(frames) != 1 {
		t.Fatalf("outbound frames = %d, want 1", len(frames))
	}
	controlID := uint32(frames[0].GetHeader().GetStreamId())
	var openMsg pb.PivotMessage
	if err := proto.Unmarshal(frames[0].GetPayload(), &openMsg); err != nil {
		t.Fatal(err)
	}
	po := openMsg.GetOpen()
	if po.GetProtocol() != "reverse" || po.GetHost() != "127.0.0.1" || po.GetPort() != 18443 {
		t.Fatalf("PivotOpen = %+v", po)
	}
	// Complete the control-stream bind handshake.
	if err := m.HandleFrame("sess-rev", pivotFrame(t, controlID, &pb.PivotMessage{Body: &pb.PivotMessage_OpenResult{
		OpenResult: &pb.PivotOpenResult{Ok: true},
	}})); err != nil {
		t.Fatal(err)
	}
	if err := listener.WaitOpen(ctx); err != nil {
		t.Fatalf("WaitOpen: %v", err)
	}

	// Implant-side accepted connection arrives as an even inbound stream id
	// referencing the listener control stream.
	const inboundID = 2
	if err := m.HandleFrame("sess-rev", pivotFrame(t, inboundID, &pb.PivotMessage{Body: &pb.PivotMessage_OpenResult{
		OpenResult: &pb.PivotOpenResult{Ok: true, ParentStreamId: controlID, Peer: "10.0.0.5:5555"},
	}})); err != nil {
		t.Fatal(err)
	}
	var inbound *Stream
	select {
	case inbound = <-listener.Accepted():
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for accepted reverse stream")
	}
	if inbound == nil || inbound.ID() != inboundID {
		t.Fatalf("accepted stream = %+v", inbound)
	}
	defer inbound.Close()

	// Implant -> operator data is delivered as an Event; Consume returns credit.
	if err := m.HandleFrame("sess-rev", pivotFrame(t, inboundID, &pb.PivotMessage{Body: &pb.PivotMessage_Data{
		Data: &pb.PivotData{Data: []byte("hello")},
	}})); err != nil {
		t.Fatal(err)
	}
	select {
	case ev := <-inbound.Incoming():
		if string(ev.Data) != "hello" || ev.Closed {
			t.Fatalf("inbound event = %+v", ev)
		}
	case <-time.After(time.Second):
		t.Fatal("missing inbound data event")
	}
	if err := inbound.Consume(5); err != nil {
		t.Fatal(err)
	}
	creditFrames := m.DrainOutbound("sess-rev", 10, 1<<20)
	if len(creditFrames) != 1 || creditFrames[0].GetHeader().GetStreamId() != inboundID {
		t.Fatalf("credit frames = %+v", creditFrames)
	}

	// Operator -> implant data uses the same inbound stream id and credit window.
	sent := make(chan error, 1)
	go func() { sent <- inbound.Send([]byte("world")) }()
	select {
	case err := <-sent:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("Send blocked unexpectedly")
	}
	out := m.DrainOutbound("sess-rev", 10, 1<<20)
	if len(out) != 1 || out[0].GetHeader().GetStreamId() != inboundID {
		t.Fatalf("outbound reverse data frames = %+v", out)
	}
	var dataMsg pb.PivotMessage
	if err := proto.Unmarshal(out[0].GetPayload(), &dataMsg); err != nil || string(dataMsg.GetData().GetData()) != "world" {
		t.Fatalf("outbound reverse data = %+v err=%v", dataMsg.GetData(), err)
	}

	// Remote close is delivered to the operator stream.
	if err := m.HandleFrame("sess-rev", pivotFrame(t, inboundID, &pb.PivotMessage{Body: &pb.PivotMessage_Close{
		Close: &pb.PivotClose{HalfClose: true},
	}})); err != nil {
		t.Fatal(err)
	}
	select {
	case ev := <-inbound.Incoming():
		if !ev.Closed {
			t.Fatalf("expected close event, got %+v", ev)
		}
	case <-time.After(time.Second):
		t.Fatal("missing close event")
	}

	// After the listener closes no new inbound streams are accepted.
	listener.Close()
	if err := m.HandleFrame("sess-rev", pivotFrame(t, 4, &pb.PivotMessage{Body: &pb.PivotMessage_OpenResult{
		OpenResult: &pb.PivotOpenResult{Ok: true, ParentStreamId: controlID},
	}})); err != nil {
		t.Fatal(err)
	}
	select {
	case st := <-listener.Accepted():
		t.Fatalf("accepted stream after listener close: %+v", st)
	case <-time.After(50 * time.Millisecond):
	}
}
