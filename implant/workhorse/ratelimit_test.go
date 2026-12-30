package main

import (
	"context"
	"encoding/json"
	"sync"
	"testing"
	"time"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

func TestByteLimiterPacing(t *testing.T) {
	now := time.Unix(1000, 0)
	clock := func() time.Time { return now }
	l := newByteLimiter(1, 1024, clock) // 1 KiB/s, 1 KiB burst
	if !l.Allow(1024) {
		t.Fatal("initial chunk should fit the burst")
	}
	if l.Allow(1024) {
		t.Fatal("second immediate chunk should be throttled")
	}
	now = now.Add(500 * time.Millisecond)
	if l.Allow(1024) {
		t.Fatal("half a second only refills half a chunk")
	}
	now = now.Add(500 * time.Millisecond)
	if !l.Allow(1024) {
		t.Fatal("one second should refill one chunk")
	}
	now = now.Add(time.Second)
	if !l.Allow(512) || l.Allow(600) {
		t.Fatal("partial consumption should leave 512 bytes available")
	}
	if (*byteLimiter)(nil).Allow(1<<30) != true {
		t.Fatal("nil limiter must be unlimited")
	}
}

func TestTaskStartLimiter(t *testing.T) {
	now := time.Unix(1000, 0)
	clock := func() time.Time { return now }
	l := newTaskStartLimiter()
	l.now = clock
	l.set(600) // 10/s => 100ms spacing
	if ok, _ := l.allow(now); !ok {
		t.Fatal("first start should be immediate")
	}
	if ok, wait := l.allow(now); ok || wait < 80*time.Millisecond || wait > 120*time.Millisecond {
		t.Fatalf("second start = ok=%v wait=%v, want throttled ~100ms", ok, wait)
	}
	now = now.Add(100 * time.Millisecond)
	if ok, _ := l.allow(now); !ok {
		t.Fatal("start after refill interval should be allowed")
	}
	l.set(0)
	for i := 0; i < 10; i++ {
		if ok, _ := l.allow(now); !ok {
			t.Fatal("zero tasks_per_min must disable pacing")
		}
	}
}

func TestTaskRuntimeStartRateLimitAndInteractiveBoost(t *testing.T) {
	var mu sync.Mutex
	var starts []time.Time
	exec := func(ctx context.Context, taskID, _ string, _ []byte) *pb.TaskResult {
		mu.Lock()
		starts = append(starts, time.Now())
		mu.Unlock()
		return okExecutor(ctx, taskID, "", nil)
	}
	rt := newTaskRuntime(context.Background(), exec, newBoundedIDSet(64), 4)
	defer rt.Close()
	rt.SetTasksPerMin(600) // ~100ms between starts

	if outcome, _ := rt.Submit(testDispatch("paced-1", "noop")); outcome != submitQueued {
		t.Fatalf("submit paced-1 = %v", outcome)
	}
	if outcome, _ := rt.Submit(testDispatch("paced-2", "noop")); outcome != submitQueued {
		t.Fatalf("submit paced-2 = %v", outcome)
	}
	collectResults(t, rt, 2, 2*time.Second)
	mu.Lock()
	if len(starts) != 2 {
		mu.Unlock()
		t.Fatalf("starts = %d, want 2", len(starts))
	}
	gap := starts[1].Sub(starts[0])
	mu.Unlock()
	if gap < 60*time.Millisecond || gap > 900*time.Millisecond {
		t.Fatalf("task start gap = %v, want paced ~100ms", gap)
	}

	// Interactive boost tracks running tasks carrying the dispatch flag.
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	boostRT := newTaskRuntime(context.Background(), func(ctx context.Context, taskID, _ string, _ []byte) *pb.TaskResult {
		started <- struct{}{}
		select {
		case <-release:
		case <-ctx.Done():
			return contextResult(taskID, ctx.Err())
		}
		return okExecutor(ctx, taskID, "", nil)
	}, newBoundedIDSet(16), 2)
	defer boostRT.Close()
	boostDispatch := testDispatch("boost-task", "noop")
	boostDispatch.InteractiveBoost = true
	if outcome, _ := boostRT.Submit(boostDispatch); outcome != submitQueued {
		t.Fatalf("submit boost = %v", outcome)
	}
	<-started
	if !boostRT.InteractiveBoosted() {
		t.Fatal("running boosted task did not enable interactive boost")
	}
	close(release)
	collectResults(t, boostRT, 1, time.Second)
	waitFor(t, time.Second, "boost decay", func() bool { return !boostRT.InteractiveBoosted() })
}

func TestBlobOutboxRateLimit(t *testing.T) {
	now := time.Unix(1700000000, 0)
	clock := func() time.Time { return now }
	o := newTestBlobOutbox()
	o.now = clock
	o.chunkSize = 1024
	o.chunksPerPoll = 8
	o.threshold = 10
	o.SetBlobKbps(1) // 1 KiB/s, burst 1 chunk
	payload := blobTestPayload(3 * 1024)
	b := o.Enqueue(blobTestResult("task-limited", payload))
	o.HandleControl(&pb.ControlMessage{Body: &pb.ControlMessage_BlobInitAck{BlobInitAck: &pb.BlobInitAck{
		TransferId: b.id, ChunkSize: 1024, TotalChunks: 3, State: "INIT", SackBitmap: []byte{0},
	}}})

	_, frames := o.Collect()
	if len(frames) != 1 {
		t.Fatalf("first limited collect frames = %d, want 1", len(frames))
	}
	_, frames = o.Collect()
	if len(frames) != 0 {
		t.Fatalf("immediate second collect frames = %d, want 0 (rate limited)", len(frames))
	}
	now = now.Add(time.Second)
	_, frames = o.Collect()
	if len(frames) != 1 {
		t.Fatalf("after one second collect frames = %d, want 1", len(frames))
	}
	o.SetBlobKbps(0)
	_, frames = o.Collect()
	if len(frames) != 3 {
		t.Fatalf("unlimited collect frames = %d, want all 3 unacked chunks", len(frames))
	}
}

func TestBuildTelemetryFrame(t *testing.T) {
	frame, err := buildTelemetryFrame(telemetrySnapshot{
		UptimeSec: 42, SleepSec: 30, JitterPct: 10, KeyEpoch: 2, PollCount: 7,
		TasksCompleted: 3, TasksFailed: 1, TasksRunning: 1, TasksQueued: 2,
		BlobPending: true, PivotsActive: 1, TrafficBlobKbps: 128, TrafficTasksMin: 20,
	})
	if err != nil {
		t.Fatalf("buildTelemetryFrame: %v", err)
	}
	h := frame.GetHeader()
	if h.GetType() != pb.FrameType_FRAME_TYPE_TELEMETRY || h.GetPriority() == pb.FramePriority_FRAME_PRIORITY_UNSPECIFIED ||
		int(h.GetPayloadSize()) != len(frame.GetPayload()) {
		t.Fatalf("telemetry header = %+v payload=%d", h, len(frame.GetPayload()))
	}
	var decoded map[string]any
	if err := json.Unmarshal(frame.GetPayload(), &decoded); err != nil {
		t.Fatalf("decode telemetry: %v", err)
	}
	if decoded["uptime_sec"] != float64(42) || decoded["tasks_completed"] != float64(3) ||
		decoded["blob_pending"] != true || decoded["traffic_blob_kbps"] != float64(128) {
		t.Fatalf("telemetry payload = %#v", decoded)
	}
}
