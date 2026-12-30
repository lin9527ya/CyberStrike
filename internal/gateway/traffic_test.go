package gateway

import (
	"context"
	"testing"

	"google.golang.org/protobuf/proto"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

func decodeTrafficPolicyFrame(t *testing.T, f *pb.Frame) *pb.TrafficPolicy {
	t.Helper()
	if f == nil {
		t.Fatal("expected traffic policy frame")
	}
	if f.GetHeader().GetType() != pb.FrameType_FRAME_TYPE_CONTROL || f.GetHeader().GetPriority() != pb.FramePriority_FRAME_PRIORITY_P0 {
		t.Fatalf("frame header = %v", f.GetHeader())
	}
	var cm pb.ControlMessage
	if err := proto.Unmarshal(f.GetPayload(), &cm); err != nil {
		t.Fatalf("decode control message: %v", err)
	}
	tp := cm.GetTrafficPolicy()
	if tp == nil {
		t.Fatalf("control message is not a traffic policy: %v", &cm)
	}
	return tp
}

func TestTrafficPolicyFrameGenerationSemantics(t *testing.T) {
	ctx := context.Background()
	g, sessionID := newPolicyTestGateway(t)
	tr := &transport{sessionID: sessionID}

	if f, err := g.trafficPolicyFrame(ctx, tr); err != nil || f != nil {
		t.Fatalf("gen 0 frame = (%v, %v), want nil", f, err)
	}
	if _, err := g.store.DB().ExecContext(ctx, `
UPDATE sessions SET traffic_blob_kbps = 256, traffic_tasks_per_min = 12, traffic_generation = 1
WHERE session_id = ?`, sessionID); err != nil {
		t.Fatal(err)
	}
	f, err := g.trafficPolicyFrame(ctx, tr)
	if err != nil {
		t.Fatalf("traffic policy frame: %v", err)
	}
	tp := decodeTrafficPolicyFrame(t, f)
	if tp.GetBlobKbps() != 256 || tp.GetTasksPerMin() != 12 {
		t.Fatalf("traffic policy = %+v", tp)
	}
	if f2, err := g.trafficPolicyFrame(ctx, tr); err != nil || f2 != nil {
		t.Fatalf("second call for same generation = (%v, %v), want nil", f2, err)
	}
	if _, err := g.store.DB().ExecContext(ctx, `
UPDATE sessions SET traffic_blob_kbps = 0, traffic_tasks_per_min = 0, traffic_generation = 2
WHERE session_id = ?`, sessionID); err != nil {
		t.Fatal(err)
	}
	clearFrame, err := g.trafficPolicyFrame(ctx, tr)
	if err != nil {
		t.Fatalf("clear frame: %v", err)
	}
	tpClear := decodeTrafficPolicyFrame(t, clearFrame)
	if tpClear.GetBlobKbps() != 0 || tpClear.GetTasksPerMin() != 0 {
		t.Fatalf("clear traffic policy = %+v", tpClear)
	}
	tr2 := &transport{sessionID: sessionID}
	if f, err := g.trafficPolicyFrame(ctx, tr2); err != nil || f == nil {
		t.Fatalf("new transport frame = (%v, %v), want clear policy", f, err)
	}
}
