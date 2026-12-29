package pivot

import (
	"errors"
	"fmt"
	"sync"

	"google.golang.org/protobuf/proto"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/wire"
)

// RelayHTTPHandler executes one relayed child HTTP request against the normal
// Teamserver gateway handler and returns the serialized HTTP response.
type RelayHTTPHandler func(parentSessionID string, req *pb.RelayHTTPRequest) *pb.RelayHTTPResponse

// RelayManager carries isolated P2P child HTTP carriers over L3 RELAY frames
// on the parent's authenticated poll channel. Responses are queued for the
// parent's next poll response.
type RelayManager struct {
	mu       sync.Mutex
	handler  RelayHTTPHandler
	outbound map[string][]*pb.Frame
	bytes    map[string]int
	seq      map[string]uint64
}

func NewRelayManager(handler RelayHTTPHandler) *RelayManager {
	return &RelayManager{
		handler: handler, outbound: map[string][]*pb.Frame{},
		bytes: map[string]int{}, seq: map[string]uint64{},
	}
}

// HandleFrame processes a RelayHTTPRequest from a parent implant. Requests
// are bounded by the gateway's own body limit; the handler is run synchronously
// so the response can travel in the same poll response when possible.
func (m *RelayManager) HandleFrame(parentSessionID string, frame *pb.Frame) error {
	if frame == nil || frame.GetHeader() == nil {
		return nil
	}
	var msg pb.RelayMessage
	if err := proto.Unmarshal(frame.GetPayload(), &msg); err != nil {
		return fmt.Errorf("relay: bad frame payload: %w", err)
	}
	req := msg.GetRequest()
	if req == nil {
		return nil
	}
	if req.GetRequestId() == 0 {
		return errors.New("relay: request_id required")
	}
	var resp *pb.RelayHTTPResponse
	if m.handler != nil {
		resp = m.handler(parentSessionID, req)
	}
	if resp == nil {
		resp = &pb.RelayHTTPResponse{RequestId: req.GetRequestId(), StatusCode: 502, Error: "relay handler unavailable"}
	}
	resp.RequestId = req.GetRequestId()
	return m.enqueueResponse(parentSessionID, resp)
}

func (m *RelayManager) enqueueResponse(sessionID string, resp *pb.RelayHTTPResponse) error {
	payload, err := wire.MarshalDeterministic(&pb.RelayMessage{Body: &pb.RelayMessage_Response{Response: resp}})
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.bytes[sessionID]+len(payload) > maxOutboundBytesPerSession {
		return ErrBackpressure
	}
	m.seq[sessionID]++
	frame := &pb.Frame{
		Header: &pb.FrameHeader{
			Version: wire.FrameVersion, Type: pb.FrameType_FRAME_TYPE_RELAY,
			Priority: pb.FramePriority_FRAME_PRIORITY_PIVOT,
			StreamId: resp.GetRequestId(), Sequence: m.seq[sessionID],
			PayloadSize: uint32(len(payload)),
		},
		Payload: payload,
	}
	m.outbound[sessionID] = append(m.outbound[sessionID], frame)
	m.bytes[sessionID] += len(payload)
	return nil
}

// DrainOutbound returns queued RELAY response frames for one poll response.
func (m *RelayManager) DrainOutbound(sessionID string, maxFrames, maxBytes int) []*pb.Frame {
	if maxFrames <= 0 {
		maxFrames = 32
	}
	if maxBytes <= 0 {
		maxBytes = 256 << 10
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	queue := m.outbound[sessionID]
	if len(queue) == 0 {
		return nil
	}
	var frames []*pb.Frame
	bytes := 0
	n := 0
	for _, f := range queue {
		if n >= maxFrames {
			break
		}
		if bytes > 0 && bytes+len(f.Payload) > maxBytes {
			break
		}
		frames = append(frames, f)
		bytes += len(f.Payload)
		n++
	}
	if n == 0 {
		return nil
	}
	m.outbound[sessionID] = queue[n:]
	m.bytes[sessionID] -= bytes
	if len(m.outbound[sessionID]) == 0 {
		delete(m.outbound, sessionID)
		delete(m.bytes, sessionID)
	}
	return frames
}

// Pending reports whether a session has queued relay responses.
func (m *RelayManager) Pending(sessionID string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.outbound[sessionID])
}

// CloseSession drops queued relay responses and sequence state for a session
// when its transport is lost or the session is revoked.
func (m *RelayManager) CloseSession(sessionID string) {
	m.mu.Lock()
	delete(m.outbound, sessionID)
	delete(m.bytes, sessionID)
	delete(m.seq, sessionID)
	m.mu.Unlock()
}
