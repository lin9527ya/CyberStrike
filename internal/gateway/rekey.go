package gateway

import (
	"context"
	"database/sql"
	"errors"
	"time"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/wire"
)

// resolveKeyEpoch decides which transport key epoch a handshake request may
// use. A fresh handshake asks for 0 (adopt) or 1; an existing session accepts
// 0 (adopt the persisted epoch), its current epoch (reconnect) or current+1
// (rekey). Anything else is a conflict.
func resolveKeyEpoch(requested uint32, existing uint32, hasSession bool) (epoch uint32, rekey bool, ok bool) {
	if !hasSession {
		if requested == 0 || requested == 1 {
			return 1, false, true
		}
		return 0, false, false
	}
	if existing == 0 {
		existing = 1
	}
	switch {
	case requested == 0 || requested == existing:
		return existing, false, true
	case requested == existing+1:
		return requested, true, true
	default:
		return 0, false, false
	}
}

// shouldNotifyRekey reports whether the server should ask the implant to
// rekey this transport now. A zero maxBytes or maxAge disables that trigger.
func shouldNotifyRekey(age time.Duration, bytes, maxBytes uint64, maxAge time.Duration, notified bool) bool {
	if notified {
		return false
	}
	if maxAge > 0 && age >= maxAge {
		return true
	}
	if maxBytes > 0 && bytes >= maxBytes {
		return true
	}
	return false
}

// heartbeatPolicyFrame returns a P0 HeartbeatPolicy control frame when the
// session's stored policy generation is newer than what this transport has
// already received. It mirrors endpointUpdateFrame: delivery is idempotent per
// transport and re-sent automatically after any reconnect or rekey.
func (g *Gateway) heartbeatPolicyFrame(ctx context.Context, t *transport) (*pb.Frame, error) {
	var hbSleep, hbJitter, hbGen, hbTail uint32
	var hbWindow string
	err := g.store.DB().QueryRowContext(ctx, `
SELECT hb_sleep_sec, hb_jitter_pct, hb_work_window, hb_generation, hb_long_tail_pct
FROM sessions WHERE session_id = ?`, t.sessionID).Scan(&hbSleep, &hbJitter, &hbWindow, &hbGen, &hbTail)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if hbGen <= t.lastPolicyGen {
		return nil, nil
	}
	t.lastPolicyGen = hbGen
	policy := &pb.HeartbeatPolicy{}
	if hbSleep > 0 {
		policy.SleepSec, policy.JitterPct, policy.WorkWindow, policy.LongTailPct = hbSleep, hbJitter, hbWindow, hbTail
	}
	msg := &pb.ControlMessage{Body: &pb.ControlMessage_HeartbeatPolicy{HeartbeatPolicy: policy}}
	payload, err := wire.MarshalDeterministic(msg)
	if err != nil {
		return nil, err
	}
	return &pb.Frame{
		Header: &pb.FrameHeader{
			Version: wire.FrameVersion, Type: pb.FrameType_FRAME_TYPE_CONTROL,
			Priority: pb.FramePriority_FRAME_PRIORITY_P0, Sequence: 3, PayloadSize: uint32(len(payload)),
		},
		Payload: payload,
	}, nil
}

// rekeyNoticeFrame returns a P0 KeyEpochNotice once per transport when its
// age or byte volume crosses the configured rekey thresholds.
func (g *Gateway) rekeyNoticeFrame(t *transport, now time.Time) *pb.Frame {
	if t.epoch == 0 || t.createdAt.IsZero() {
		return nil
	}
	age := now.Sub(t.createdAt)
	if !shouldNotifyRekey(age, t.bytesIn+t.bytesOut, g.RekeyAfterBytes, g.RekeyAfterAge, t.rekeyNotified) {
		return nil
	}
	t.rekeyNotified = true
	msg := &pb.ControlMessage{Body: &pb.ControlMessage_KeyEpochNotice{
		KeyEpochNotice: &pb.KeyEpochNotice{KeyEpoch: t.epoch + 1},
	}}
	payload, err := wire.MarshalDeterministic(msg)
	if err != nil {
		return nil
	}
	return &pb.Frame{
		Header: &pb.FrameHeader{
			Version: wire.FrameVersion, Type: pb.FrameType_FRAME_TYPE_CONTROL,
			Priority: pb.FramePriority_FRAME_PRIORITY_P0, Sequence: 4, PayloadSize: uint32(len(payload)),
		},
		Payload: payload,
	}
}

// serverKeyUpdateFrame returns a P0 ServerKeyUpdate carrying the current
// rotated server static key while this transport was established with an
// older server key epoch. It is re-sent on every poll until the implant
// adopts the key and re-handshakes (the new transport starts with the new
// epoch, so delivery is naturally idempotent and loss tolerant).
func (g *Gateway) serverKeyUpdateFrame(t *transport) *pb.Frame {
	if g.serverKeys == nil {
		return nil
	}
	ann := g.serverKeys.ServerKeyAnnouncement()
	if ann == nil || ann.Epoch == 0 || len(ann.PublicKey) != 32 || len(ann.Signature) == 0 {
		return nil
	}
	if t.serverKeyEpoch >= ann.Epoch {
		return nil
	}
	msg := &pb.ControlMessage{Body: &pb.ControlMessage_ServerKeyUpdate{
		ServerKeyUpdate: &pb.ServerKeyUpdate{
			Epoch:     ann.Epoch,
			PublicKey: append([]byte(nil), ann.PublicKey...),
			Signature: append([]byte(nil), ann.Signature...),
		},
	}}
	payload, err := wire.MarshalDeterministic(msg)
	if err != nil {
		return nil
	}
	return &pb.Frame{
		Header: &pb.FrameHeader{
			Version: wire.FrameVersion, Type: pb.FrameType_FRAME_TYPE_CONTROL,
			Priority: pb.FramePriority_FRAME_PRIORITY_P0, Sequence: 5, PayloadSize: uint32(len(payload)),
		},
		Payload: payload,
	}
}

// trafficPolicyFrame returns a P0 TrafficPolicy control frame when the
// session's stored traffic policy generation is newer than what this transport
// has already received. A zero policy clears the override (unlimited) and the
// frame is re-sent automatically after reconnect or rekey.
func (g *Gateway) trafficPolicyFrame(ctx context.Context, t *transport) (*pb.Frame, error) {
	if t == nil || t.sessionID == "" {
		return nil, nil
	}
	var blobKbps, tasksPerMin, gen uint32
	err := g.store.DB().QueryRowContext(ctx, `
SELECT traffic_blob_kbps, traffic_tasks_per_min, traffic_generation
FROM sessions WHERE session_id = ?`, t.sessionID).Scan(&blobKbps, &tasksPerMin, &gen)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if gen <= t.lastTrafficGen {
		return nil, nil
	}
	t.lastTrafficGen = gen
	policy := &pb.TrafficPolicy{}
	if blobKbps > 0 || tasksPerMin > 0 {
		policy.BlobKbps, policy.TasksPerMin = blobKbps, tasksPerMin
	}
	msg := &pb.ControlMessage{Body: &pb.ControlMessage_TrafficPolicy{TrafficPolicy: policy}}
	payload, err := wire.MarshalDeterministic(msg)
	if err != nil {
		return nil, err
	}
	return &pb.Frame{
		Header: &pb.FrameHeader{
			Version: wire.FrameVersion, Type: pb.FrameType_FRAME_TYPE_CONTROL,
			Priority: pb.FramePriority_FRAME_PRIORITY_P0, PayloadSize: uint32(len(payload)),
		},
		Payload: payload,
	}, nil
}
