package pivot

import (
	"testing"

	"google.golang.org/protobuf/proto"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

func TestRelayManagerRequestResponse(t *testing.T) {
	var seenParent string
	m := NewRelayManager(func(parent string, req *pb.RelayHTTPRequest) *pb.RelayHTTPResponse {
		seenParent = parent
		if req.GetPath() != "/v1/poll" {
			return &pb.RelayHTTPResponse{RequestId: req.GetRequestId(), StatusCode: 404, Error: "not found"}
		}
		return &pb.RelayHTTPResponse{RequestId: req.GetRequestId(), StatusCode: 200,
			Headers: map[string]string{"Content-Type": "application/x-protobuf"}, Body: []byte("ok")}
	})
	payload, _ := proto.Marshal(&pb.RelayMessage{Body: &pb.RelayMessage_Request{Request: &pb.RelayHTTPRequest{
		RequestId: 42, Method: "POST", Path: "/v1/poll", Headers: map[string]string{"X-CS-Transport": "abc"}, Body: []byte{1, 2},
	}}})
	frame := &pb.Frame{Header: &pb.FrameHeader{Version: 1, Type: pb.FrameType_FRAME_TYPE_RELAY,
		Priority: pb.FramePriority_FRAME_PRIORITY_PIVOT, StreamId: 42}, Payload: payload}
	if err := m.HandleFrame("parent-1", frame); err != nil {
		t.Fatal(err)
	}
	if seenParent != "parent-1" {
		t.Fatalf("parent = %q", seenParent)
	}
	frames := m.DrainOutbound("parent-1", 10, 1<<20)
	if len(frames) != 1 || frames[0].GetHeader().GetType() != pb.FrameType_FRAME_TYPE_RELAY {
		t.Fatalf("frames = %v", frames)
	}
	var msg pb.RelayMessage
	if err := proto.Unmarshal(frames[0].GetPayload(), &msg); err != nil {
		t.Fatal(err)
	}
	resp := msg.GetResponse()
	if resp.GetRequestId() != 42 || resp.GetStatusCode() != 200 || string(resp.GetBody()) != "ok" {
		t.Fatalf("response = %+v", resp)
	}
	if m.Pending("parent-1") != 0 {
		t.Fatal("relay queue not drained")
	}
}
