package pivot

import (
	"context"
	"testing"

	"google.golang.org/protobuf/proto"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

func TestOpenPtyStreamQueuesOpenResizeAndAwaitOpen(t *testing.T) {
	m := NewManager(nil)
	stream, err := m.OpenPty(context.Background(), "sess-pty", "/bin/sh", "xterm-256color", 120, 40)
	if err != nil {
		t.Fatalf("OpenPty: %v", err)
	}
	frames := m.DrainOutbound("sess-pty", 1, 1<<20)
	if len(frames) != 1 {
		t.Fatalf("open frames = %d, want 1", len(frames))
	}
	var openMsg pb.PivotMessage
	if err := proto.Unmarshal(frames[0].GetPayload(), &openMsg); err != nil {
		t.Fatal(err)
	}
	open := openMsg.GetOpen()
	if open == nil || open.GetProtocol() != "pty" || open.GetShell() != "/bin/sh" || open.GetTerm() != "xterm-256color" ||
		open.GetCols() != 120 || open.GetRows() != 40 || frames[0].GetHeader().GetStreamId() != uint64(stream.ID()) {
		t.Fatalf("open pivot message = %+v", &openMsg)
	}
	if err := stream.Resize(80, 24); err != nil {
		t.Fatalf("Resize: %v", err)
	}
	frames = m.DrainOutbound("sess-pty", 1, 1<<20)
	if len(frames) != 1 {
		t.Fatalf("resize frames = %d, want 1", len(frames))
	}
	var resizeMsg pb.PivotMessage
	if err := proto.Unmarshal(frames[0].GetPayload(), &resizeMsg); err != nil {
		t.Fatal(err)
	}
	rs := resizeMsg.GetPtyResize()
	if rs == nil || rs.GetCols() != 80 || rs.GetRows() != 24 || frames[0].GetHeader().GetStreamId() != uint64(stream.ID()) {
		t.Fatalf("resize pivot message = %+v", &resizeMsg)
	}
	// Simulate the implant acknowledging the PTY open.
	payload, err := proto.Marshal(&pb.PivotMessage{Body: &pb.PivotMessage_OpenResult{
		OpenResult: &pb.PivotOpenResult{Ok: true, Pid: 4242, Shell: "/bin/sh"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	ack := &pb.Frame{
		Header:  &pb.FrameHeader{Type: pb.FrameType_FRAME_TYPE_PIVOT, StreamId: uint64(stream.ID()), PayloadSize: uint32(len(payload))},
		Payload: payload,
	}
	if err := m.HandleFrame("sess-pty", ack); err != nil {
		t.Fatalf("HandleFrame ack: %v", err)
	}
	if err := stream.WaitOpen(context.Background()); err != nil {
		t.Fatalf("WaitOpen: %v", err)
	}
	if _, err := m.OpenPty(context.Background(), "", "", "", 1, 1); err == nil {
		t.Fatal("OpenPty accepted missing session id")
	}
}
