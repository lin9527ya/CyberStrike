package pivot

import (
	"context"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

func drainPivotData(t *testing.T, m *Manager, sessionID string) (int, []byte) {
	t.Helper()
	frames := m.DrainOutbound(sessionID, 1024, 1<<20)
	total := 0
	var data []byte
	for _, f := range frames {
		var msg pb.PivotMessage
		if err := proto.Unmarshal(f.GetPayload(), &msg); err != nil {
			t.Fatal(err)
		}
		if d := msg.GetData(); d != nil {
			total += len(d.GetData())
			data = append(data, d.GetData()...)
		}
	}
	return total, data
}

func TestStreamCreditWindowAndConsume(t *testing.T) {
	m := NewManager(nil)
	ctx := context.Background()
	s, err := m.Open(ctx, "sess-1", "127.0.0.1", 8080)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	// Complete open and consume the open frame.
	openFrame := m.DrainOutbound("sess-1", 1, 1<<20)[0]
	if err := m.HandleFrame("sess-1", &pb.Frame{
		Header: openFrame.GetHeader(),
		Payload: mustPivotMessage(t, &pb.PivotMessage{Body: &pb.PivotMessage_OpenResult{
			OpenResult: &pb.PivotOpenResult{Ok: true},
		}}),
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.WaitOpen(ctx); err != nil {
		t.Fatal(err)
	}

	payload := make([]byte, 100<<10)
	for i := range payload {
		payload[i] = byte(i)
	}
	sent := make(chan error, 1)
	go func() { sent <- s.Send(payload) }()

	// Initial credit allows exactly 64 KiB to leave before any CREDIT arrives.
	deadline := time.Now().Add(2 * time.Second)
	var first int
	for time.Now().Before(deadline) {
		n, _ := drainPivotData(t, m, "sess-1")
		first += n
		if first >= initialStreamCredit {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if first != initialStreamCredit {
		t.Fatalf("initial window sent %d bytes, want %d", first, initialStreamCredit)
	}
	select {
	case err := <-sent:
		t.Fatalf("Send returned before credit was returned: %v", err)
	case <-time.After(80 * time.Millisecond):
	}
	// Return credit in small increments; remaining 36 KiB must then flow.
	for i := 0; i < 3; i++ {
		if err := m.HandleFrame("sess-1", &pb.Frame{
			Header: &pb.FrameHeader{Version: 1, Type: pb.FrameType_FRAME_TYPE_PIVOT,
				Priority: pb.FramePriority_FRAME_PRIORITY_PIVOT, StreamId: uint64(s.ID())},
			Payload: mustPivotMessage(t, &pb.PivotMessage{Body: &pb.PivotMessage_Credit{
				Credit: &pb.PivotCredit{CreditBytes: 16 << 10},
			}}),
		}); err != nil {
			t.Fatal(err)
		}
	}
	select {
	case err := <-sent:
		if err != nil {
			t.Fatalf("Send failed after credit: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Send stayed blocked after credit returned")
	}
	rest, got := drainPivotData(t, m, "sess-1")
	if first+rest != len(payload) {
		t.Fatalf("total sent %d, want %d", first+rest, len(payload))
	}
	if len(got) != len(payload)-first {
		t.Fatalf("rest payload len %d", len(got))
	}

	// Consume() must emit an explicit PivotCredit frame back to the implant.
	if err := s.Consume(1234); err != nil {
		t.Fatal(err)
	}
	frames := m.DrainOutbound("sess-1", 10, 1<<20)
	if len(frames) != 1 {
		t.Fatalf("consume frames = %d", len(frames))
	}
	var creditMsg pb.PivotMessage
	if err := proto.Unmarshal(frames[0].GetPayload(), &creditMsg); err != nil {
		t.Fatal(err)
	}
	if creditMsg.GetCredit().GetCreditBytes() != 1234 {
		t.Fatalf("credit frame = %+v", creditMsg.GetCredit())
	}
}

func mustPivotMessage(t *testing.T, msg *pb.PivotMessage) []byte {
	t.Helper()
	raw, err := proto.Marshal(msg)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
