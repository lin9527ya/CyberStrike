// Package soak implements a deterministic in-process scale baseline for the
// Teamserver core: it registers synthetic sessions through the world model,
// submits a configurable number of governed tasks concurrently, drains the
// outbox through the real dispatcher/projection and reports latency metrics.
// It performs no network or LLM calls and uses a temporary data directory
// unless DataDir is supplied.
package soak

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/events"
	"github.com/cyberstrike/cyberstrike/internal/id"
	"github.com/cyberstrike/cyberstrike/internal/store"
	"github.com/cyberstrike/cyberstrike/internal/task"
	"github.com/cyberstrike/cyberstrike/internal/worldmodel"
)

const (
	DefaultSessions = 200
	DefaultTasks    = 5000
	DefaultWorkers  = 16
	maxSessions     = 2000
	maxTasks        = 100000
	maxWorkers      = 128
)

type Config struct {
	Sessions int
	Tasks    int
	Workers  int
	DataDir  string
	// Capability defaults to linux.whoami; must be a low-noise AI-allowed capability.
	Capability string
	// OutboxTimeout bounds dispatcher drain; default 60s.
	OutboxTimeout time.Duration
}

// Metrics is the structured scale report.
type Metrics struct {
	Sessions        int     `json:"sessions"`
	TasksRequested  int     `json:"tasks_requested"`
	TasksCreated    int     `json:"tasks_created"`
	TasksFailed     int     `json:"tasks_failed"`
	Workers         int     `json:"workers"`
	Capability      string  `json:"capability"`
	SessionSetupMS  int64   `json:"session_setup_ms"`
	TaskCreateMS    int64   `json:"task_create_ms"`
	TotalMS         int64   `json:"total_ms"`
	TasksPerSecond  float64 `json:"tasks_per_second"`
	P50LatencyMS    float64 `json:"p50_latency_ms"`
	P95LatencyMS    float64 `json:"p95_latency_ms"`
	P99LatencyMS    float64 `json:"p99_latency_ms"`
	OutboxEvents    int     `json:"outbox_events"`
	OutboxPublished int     `json:"outbox_published"`
	OutboxDrainMS   int64   `json:"outbox_drain_ms"`
	DatabaseBytes   int64   `json:"database_bytes"`
	HeapAllocBytes  uint64  `json:"heap_alloc_bytes"`
	FirstError      string  `json:"first_error,omitempty"`
}

func normalize(cfg Config) (Config, error) {
	if cfg.Sessions == 0 {
		cfg.Sessions = DefaultSessions
	}
	if cfg.Tasks == 0 {
		cfg.Tasks = DefaultTasks
	}
	if cfg.Workers == 0 {
		cfg.Workers = DefaultWorkers
	}
	if cfg.Sessions < 1 || cfg.Sessions > maxSessions {
		return cfg, fmt.Errorf("soak: sessions must be 1..%d", maxSessions)
	}
	if cfg.Tasks < 1 || cfg.Tasks > maxTasks {
		return cfg, fmt.Errorf("soak: tasks must be 1..%d", maxTasks)
	}
	if cfg.Workers < 1 || cfg.Workers > maxWorkers {
		return cfg, fmt.Errorf("soak: workers must be 1..%d", maxWorkers)
	}
	if cfg.Capability == "" {
		cfg.Capability = "linux.whoami"
	}
	if cfg.OutboxTimeout <= 0 {
		cfg.OutboxTimeout = 60 * time.Second
	}
	return cfg, nil
}

func percentile(sorted []time.Duration, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	idx := int(float64(len(sorted)-1) * p)
	if idx < 0 {
		idx = 0
	}
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return float64(sorted[idx].Microseconds()) / 1000.0
}

// Run executes one scale baseline pass.
func Run(ctx context.Context, cfg Config) (*Metrics, error) {
	cfg, err := normalize(cfg)
	if err != nil {
		return nil, err
	}
	start := time.Now()
	cleanupDir := false
	dir := cfg.DataDir
	if dir == "" {
		dir, err = os.MkdirTemp("", "cs-soak-*")
		if err != nil {
			return nil, err
		}
		cleanupDir = true
	}
	defer func() {
		if cleanupDir {
			_ = os.RemoveAll(dir)
		}
	}()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	dbPath := filepath.Join(dir, "teamserver.db")
	if _, statErr := os.Stat(dbPath); statErr == nil {
		return nil, fmt.Errorf("soak: %s already exists; use an empty data directory", dir)
	}
	db, err := store.Open(dbPath)
	if err != nil {
		return nil, err
	}
	if err := store.Migrate(ctx, db); err != nil {
		_ = db.Close()
		return nil, err
	}
	st := store.New(db)
	closeStore := func() {
		_ = st.Close()
	}
	defer closeStore()

	world := worldmodel.New(st)
	taskEngine := task.New(st, world, nil)
	now := time.Now().UTC()
	if _, err := db.ExecContext(ctx, `
INSERT INTO listeners (listener_id, name, kind, url, vrf_id, allowed_cidrs_json, status, created_at, updated_at)
VALUES ('listener-soak','soak','HTTP','http://127.0.0.1:0','vrf-soak','["0.0.0.0/0"]','ACTIVE',?,?)`, now.UnixMilli(), now.UnixMilli()); err != nil {
		return nil, err
	}
	m := &Metrics{Sessions: cfg.Sessions, TasksRequested: cfg.Tasks, Workers: cfg.Workers, Capability: cfg.Capability}
	sessionIDs := make([]string, 0, cfg.Sessions)
	setupStart := time.Now()
	for i := 0; i < cfg.Sessions; i++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		implantUUID := fmt.Sprintf("soak-implant-%05d", i)
		sid, err := world.RegisterCheckin(ctx, worldmodel.CheckinInput{
			TraceID: fmt.Sprintf("soak-checkin-%05d", i), ListenerID: "listener-soak", VRFID: "vrf-soak",
			ImplantUUID: implantUUID,
			Report: &pb.CheckinReport{
				ImplantUuid: implantUUID, Hostname: fmt.Sprintf("soak-host-%05d", i),
				OsFamily: "linux", OsBuild: "6.12", Arch: "amd64",
				Username: "soak-user", Uid: 1000, MachineId: fmt.Sprintf("soak-machine-%05d", i),
				SleepSec: 1, JitterPct: 10,
				IpAddresses: []string{fmt.Sprintf("10.%d.%d.%d", (i/65025)%250+1, (i/255)%255, i%254+1)},
			},
			Now: now,
		})
		if err != nil {
			return nil, fmt.Errorf("soak: register session %d: %w", i, err)
		}
		sessionIDs = append(sessionIDs, sid)
	}
	m.Sessions = len(sessionIDs)
	m.SessionSetupMS = time.Since(setupStart).Milliseconds()

	type job struct {
		index int
		sid   string
	}
	jobs := make(chan job)
	var created, failed atomic.Int64
	var firstErrMu sync.Mutex
	var firstErr string
	latencies := make([]time.Duration, 0, cfg.Tasks)
	var latMu sync.Mutex
	taskStart := time.Now()
	var wg sync.WaitGroup
	for w := 0; w < cfg.Workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			localLat := make([]time.Duration, 0, cfg.Tasks/cfg.Workers+8)
			for j := range jobs {
				t0 := time.Now()
				traceID := fmt.Sprintf("soak-trace-%04d", j.index%max(1, cfg.Sessions))
				_, cerr := taskEngine.Create(ctx, task.CreateInput{
					SessionID: j.sid, CapabilityID: cfg.Capability, ParamsJSON: []byte(`{}`),
					IdempotencyKey: id.New(), TraceID: traceID,
					ActorID: "soak-operator", ActorKind: pb.ActorKind_ACTOR_KIND_HUMAN, ActorPriority: 1,
				})
				localLat = append(localLat, time.Since(t0))
				if cerr != nil {
					failed.Add(1)
					firstErrMu.Lock()
					if firstErr == "" {
						firstErr = cerr.Error()
					}
					firstErrMu.Unlock()
				} else {
					created.Add(1)
				}
			}
			latMu.Lock()
			latencies = append(latencies, localLat...)
			latMu.Unlock()
		}()
	}
	for i := 0; i < cfg.Tasks; i++ {
		select {
		case <-ctx.Done():
			close(jobs)
			wg.Wait()
			return nil, ctx.Err()
		case jobs <- job{index: i, sid: sessionIDs[i%len(sessionIDs)]}:
		}
	}
	close(jobs)
	wg.Wait()
	m.TasksCreated = int(created.Load())
	m.TasksFailed = int(failed.Load())
	m.FirstError = firstErr
	m.TaskCreateMS = time.Since(taskStart).Milliseconds()
	m.TotalMS = time.Since(start).Milliseconds()
	if m.TaskCreateMS > 0 {
		m.TasksPerSecond = float64(m.TasksCreated) / (float64(m.TaskCreateMS) / 1000.0)
	}
	sort.Slice(latencies, func(i, j int) bool { return latencies[i] < latencies[j] })
	m.P50LatencyMS = percentile(latencies, 0.50)
	m.P95LatencyMS = percentile(latencies, 0.95)
	m.P99LatencyMS = percentile(latencies, 0.99)

	// Drain the outbox through the real dispatcher/projection pipeline.
	var totalOutbox int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(1) FROM outbox`).Scan(&totalOutbox); err != nil {
		return nil, err
	}
	m.OutboxEvents = totalOutbox
	projection := worldmodel.NewProjection()
	if err := projection.Load(ctx, db); err != nil {
		return nil, err
	}
	bus := events.NewBus()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	dispatcher := events.NewDispatcher(st, bus, 5*time.Millisecond, logger, projection.HandleEvent)
	dctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		dispatcher.Run(dctx)
	}()
	drainStart := time.Now()
	deadline := time.Now().Add(cfg.OutboxTimeout)
	for {
		var unpublished int
		if err := db.QueryRowContext(ctx, `SELECT COUNT(1) FROM outbox WHERE published_at IS NULL`).Scan(&unpublished); err != nil {
			cancel()
			<-done
			return nil, err
		}
		if unpublished == 0 {
			break
		}
		if time.Now().After(deadline) {
			cancel()
			<-done
			return nil, fmt.Errorf("soak: outbox drain timed out with %d unpublished events", unpublished)
		}
		select {
		case <-ctx.Done():
			cancel()
			<-done
			return nil, ctx.Err()
		case <-time.After(10 * time.Millisecond):
		}
	}
	m.OutboxDrainMS = time.Since(drainStart).Milliseconds()
	cancel()
	<-done
	if err := db.QueryRowContext(ctx, `SELECT COUNT(1) FROM outbox WHERE published_at IS NOT NULL`).Scan(&m.OutboxPublished); err != nil {
		return nil, err
	}
	var size int64
	_ = filepath.Walk(dir, func(_ string, info os.FileInfo, err error) error {
		if err == nil && info != nil && !info.IsDir() {
			size += info.Size()
		}
		return nil
	})
	m.DatabaseBytes = size
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	m.HeapAllocBytes = ms.HeapAlloc
	m.TotalMS = time.Since(start).Milliseconds()
	return m, nil
}
