//go:build !ghost

package main

import (
	"io"
	"log/slog"
	"net"
	"strconv"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

func drainImplantPivot(t *testing.T, p *implantPivot) []*pb.PivotMessage {
	t.Helper()
	frames := p.DrainOutbound(128, 1<<20)
	out := make([]*pb.PivotMessage, 0, len(frames))
	for _, f := range frames {
		var msg pb.PivotMessage
		if err := proto.Unmarshal(f.GetPayload(), &msg); err != nil {
			t.Fatal(err)
		}
		out = append(out, &msg)
	}
	return out
}

func waitReverseOpenResult(t *testing.T, p *implantPivot, streamID uint32) *pb.PivotOpenResult {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		for _, msg := range drainImplantPivot(t, p) {
			if res := msg.GetOpenResult(); res != nil {
				return res
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for OpenResult on stream %d", streamID)
	return nil
}

func TestImplantReverseListenerAcceptsAndRelays(t *testing.T) {
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := probe.Addr().(*net.TCPAddr).Port
	_ = probe.Close()

	p := newImplantPivot(slog.New(slog.NewTextHandler(io.Discard, nil)))
	go p.openReverseListener(1, &pb.PivotOpen{Protocol: "reverse", Host: "127.0.0.1", Port: uint32(port)})
	res := waitReverseOpenResult(t, p, 1)
	if !res.GetOk() {
		t.Fatalf("reverse listener open failed: %+v", res)
	}

	var client net.Conn
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		client, err = net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 200*time.Millisecond)
		if err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("dial reverse listener: %v", err)
	}
	defer client.Close()

	// The accepted connection arrives as an implant-initiated even stream with
	// ParentStreamId pointing at the listener control stream.
	res = waitReverseOpenResult(t, p, 2)
	if !res.GetOk() || res.GetParentStreamId() != 1 || res.GetPeer() == "" {
		t.Fatalf("accepted stream OpenResult = %+v", res)
	}
	acceptedID := uint32(2)

	if _, err := client.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	var data []byte
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && len(data) == 0 {
		for _, msg := range drainImplantPivot(t, p) {
			if d := msg.GetData(); d != nil {
				data = append(data, d.GetData()...)
			}
		}
		if len(data) == 0 {
			time.Sleep(10 * time.Millisecond)
		}
	}
	if string(data) != "ping" {
		t.Fatalf("pivot data = %q, want ping", data)
	}

	// Server -> implant direction writes to the accepted socket.
	raw, err := proto.Marshal(&pb.PivotMessage{Body: &pb.PivotMessage_Data{Data: &pb.PivotData{Data: []byte("pong")}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.HandleFrame(&pb.Frame{
		Header: &pb.FrameHeader{Version: 1, Type: pb.FrameType_FRAME_TYPE_PIVOT,
			Priority: pb.FramePriority_FRAME_PRIORITY_PIVOT, StreamId: uint64(acceptedID)},
		Payload: raw,
	}); err != nil {
		t.Fatal(err)
	}
	_ = client.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 4)
	n, err := io.ReadFull(client, buf)
	if err != nil || string(buf[:n]) != "pong" {
		t.Fatalf("read accepted socket = %q err=%v", buf[:n], err)
	}

	// Closing the operator listener control stream stops accepting.
	closeRaw, _ := proto.Marshal(&pb.PivotMessage{Body: &pb.PivotMessage_Close{Close: &pb.PivotClose{IsReset: true}}})
	if err := p.HandleFrame(&pb.Frame{
		Header: &pb.FrameHeader{Version: 1, Type: pb.FrameType_FRAME_TYPE_PIVOT,
			Priority: pb.FramePriority_FRAME_PRIORITY_PIVOT, StreamId: 1},
		Payload: closeRaw,
	}); err != nil {
		t.Fatal(err)
	}
	p.CloseAll()
}
