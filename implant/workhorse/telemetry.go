package main

import (
	"encoding/json"
	"time"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/wire"
)

const telemetryInterval = 15 * time.Minute

type telemetrySnapshot struct {
	UptimeSec        int64  `json:"uptime_sec"`
	SleepSec         uint32 `json:"sleep_sec"`
	JitterPct        uint32 `json:"jitter_pct"`
	KeyEpoch         uint32 `json:"key_epoch"`
	PollCount        uint64 `json:"poll_count"`
	TasksCompleted   uint64 `json:"tasks_completed"`
	TasksFailed      uint64 `json:"tasks_failed"`
	TasksRunning     int    `json:"tasks_running"`
	TasksQueued      int    `json:"tasks_queued"`
	BlobPending      bool   `json:"blob_pending"`
	PivotsActive     int    `json:"pivots_active"`
	TrafficBlobKbps  uint32 `json:"traffic_blob_kbps,omitempty"`
	TrafficTasksMin  uint32 `json:"traffic_tasks_per_min,omitempty"`
	InteractiveBoost bool   `json:"interactive_boost,omitempty"`
}

// buildTelemetryFrame encodes one bounded JSON telemetry frame. The gateway
// stores the payload as an untrusted observation linked to the session host;
// it never mutates canonical entities directly.
func buildTelemetryFrame(snap telemetrySnapshot) (*pb.Frame, error) {
	payload, err := json.Marshal(snap)
	if err != nil {
		return nil, err
	}
	return &pb.Frame{
		Header: &pb.FrameHeader{
			Version: wire.FrameVersion, Type: pb.FrameType_FRAME_TYPE_TELEMETRY,
			Priority:    pb.FramePriority_FRAME_PRIORITY_TASK_RESULT,
			PayloadSize: uint32(len(payload)),
		},
		Payload: payload,
	}, nil
}
