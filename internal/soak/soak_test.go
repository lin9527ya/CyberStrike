package soak

import (
	"context"
	"testing"
	"time"
)

func TestScaleBaseline200Sessions5000Tasks(t *testing.T) {
	if testing.Short() {
		t.Skip("scale baseline skipped in -short mode")
	}
	start := time.Now()
	m, err := Run(context.Background(), Config{OutboxTimeout: 2 * time.Minute})
	if err != nil {
		t.Fatalf("soak Run: %v", err)
	}
	t.Logf("scale baseline: %+v (wall=%s)", m, time.Since(start).Round(time.Millisecond))
	if m.Sessions != 200 || m.TasksRequested != 5000 || m.TasksCreated != 5000 || m.TasksFailed != 0 {
		t.Fatalf("unexpected scale counts: %+v", m)
	}
	if m.OutboxEvents == 0 || m.OutboxPublished != m.OutboxEvents {
		t.Fatalf("outbox not fully drained: events=%d published=%d", m.OutboxEvents, m.OutboxPublished)
	}
	if m.TasksPerSecond <= 0 || m.P99LatencyMS <= 0 {
		t.Fatalf("missing throughput/latency metrics: %+v", m)
	}
}

func TestConfigValidationAndSmallRun(t *testing.T) {
	if _, err := normalize(Config{Sessions: -1}); err == nil {
		t.Fatal("negative sessions accepted")
	}
	if _, err := normalize(Config{Workers: maxWorkers + 1}); err == nil {
		t.Fatal("too many workers accepted")
	}
	m, err := Run(context.Background(), Config{Sessions: 4, Tasks: 20, Workers: 4, OutboxTimeout: 30 * time.Second})
	if err != nil {
		t.Fatalf("small soak: %v", err)
	}
	if m.Sessions != 4 || m.TasksCreated != 20 || m.TasksFailed != 0 || m.OutboxPublished != m.OutboxEvents {
		t.Fatalf("small soak metrics = %+v", m)
	}
}

func TestContinuousSoakDurationAndProgress(t *testing.T) {
	var progress []Progress
	m, err := Run(context.Background(), Config{
		Sessions: 4, Tasks: 10, Workers: 2,
		Duration: 200 * time.Millisecond, ProgressInterval: 40 * time.Millisecond,
		OutboxTimeout: 10 * time.Second,
		Progress: func(p Progress) {
			progress = append(progress, p)
		},
	})
	if err != nil {
		t.Fatalf("continuous soak: %v", err)
	}
	if m.Cycles < 2 {
		t.Fatalf("cycles = %d, want >= 2 in 200ms continuous run", m.Cycles)
	}
	if m.TasksRequested != m.Cycles*10 || m.TasksCreated != m.TasksRequested || m.TasksFailed != 0 {
		t.Fatalf("continuous task counts = %+v", m)
	}
	if m.OutboxPublished != m.OutboxEvents || m.OutboxEvents == 0 {
		t.Fatalf("continuous outbox = %d/%d", m.OutboxPublished, m.OutboxEvents)
	}
	if len(progress) == 0 {
		t.Fatal("continuous soak emitted no progress snapshots")
	}
	last := progress[len(progress)-1]
	if last.Cycles == 0 || last.TasksCreated == 0 || last.ElapsedMS <= 0 || last.DatabaseBytes <= 0 {
		t.Fatalf("progress snapshot = %+v", last)
	}
	if m.PeakDatabaseBytes <= 0 || m.PeakHeapBytes == 0 || m.LatencySamples == 0 {
		t.Fatalf("continuous metrics missing peaks/samples: %+v", m)
	}
	if _, err := normalize(Config{Duration: -1}); err == nil {
		t.Fatal("negative duration accepted")
	}
}
