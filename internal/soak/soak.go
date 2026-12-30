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
	// OutboxTimeout bounds dispatcher drain per cycle; default 60s.
	OutboxTimeout time.Duration
	// Duration > 0 runs continuous soak cycles (Tasks per cycle, with the same
	// sessions and retained database) until the duration elapses. Zero keeps
	// the single-batch scale baseline behavior.
	Duration time.Duration
	// ProgressInterval throttles Progress callbacks in continuous mode;
	// default 1m (single-batch runs do not emit progress unless set and
	// Progress is non-nil).
	ProgressInterval time.Duration
	// Progress, when set, receives periodic cumulative snapshots. It is called
	// synchronously from the soak goroutine and must be fast.
	Progress func(Progress)
}

// Metrics is the structured scale report.
type Metrics struct {
	Sessions          int     `json:"sessions"`
	Cycles            int     `json:"cycles"`
	TasksRequested    int     `json:"tasks_requested"`
	TasksCreated      int     `json:"tasks_created"`
	TasksFailed       int     `json:"tasks_failed"`
	Workers           int     `json:"workers"`
	Capability        string  `json:"capability"`
	SessionSetupMS    int64   `json:"session_setup_ms"`
	TaskCreateMS      int64   `json:"task_create_ms"`
	TotalMS           int64   `json:"total_ms"`
	TasksPerSecond    float64 `json:"tasks_per_second"`
	P50LatencyMS      float64 `json:"p50_latency_ms"`
	P95LatencyMS      float64 `json:"p95_latency_ms"`
	P99LatencyMS      float64 `json:"p99_latency_ms"`
	OutboxEvents      int     `json:"outbox_events"`
	OutboxPublished   int     `json:"outbox_published"`
	OutboxDrainMS     int64   `json:"outbox_drain_ms"`
	DatabaseBytes     int64   `json:"database_bytes"`
	PeakDatabaseBytes int64   `json:"peak_database_bytes"`
	HeapAllocBytes    uint64  `json:"heap_alloc_bytes"`
	PeakHeapBytes     uint64  `json:"peak_heap_bytes"`
	LatencySamples    int     `json:"latency_samples"`
	FirstError        string  `json:"first_error,omitempty"`
}

// Progress is a cumulative snapshot emitted periodically in long-running
// soak mode.
type Progress struct {
	ElapsedMS       int64   `json:"elapsed_ms"`
	Cycles          int     `json:"cycles"`
	TasksRequested  int     `json:"tasks_requested"`
	TasksCreated    int64   `json:"tasks_created"`
	TasksFailed     int64   `json:"tasks_failed"`
	OutboxEvents    int64   `json:"outbox_events"`
	OutboxPublished int64   `json:"outbox_published"`
	DatabaseBytes   int64   `json:"database_bytes"`
	HeapAllocBytes  uint64  `json:"heap_alloc_bytes"`
	TasksPerSecond  float64 `json:"tasks_per_second"`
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
	if cfg.Duration < 0 {
		return cfg, fmt.Errorf("soak: duration must not be negative")
	}
	if cfg.ProgressInterval < 0 {
		return cfg, fmt.Errorf("soak: progress interval must not be negative")
	}
	if cfg.ProgressInterval == 0 {
		cfg.ProgressInterval = time.Minute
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

func databaseBytes(dir string) int64 {
	var size int64
	_ = filepath.Walk(dir, func(_ string, info os.FileInfo, err error) error {
		if err == nil && info != nil && !info.IsDir() {
			size += info.Size()
		}
		return nil
	})
	return size
}

func mergeLatencyWindow(dst []time.Duration, add []time.Duration, limit int) []time.Duration {
	if len(add) == 0 {
		return dst
	}
	dst = append(dst, add...)
	if len(dst) > limit {
		dst = append([]time.Duration(nil), dst[len(dst)-limit:]...)
	}
	return dst
}

// Run executes one scale baseline pass, or continuous soak cycles when
// Config.Duration is set. Continuous runs retain the same sessions/database
// across cycles, drain the outbox after each cycle and report cumulative
// progress periodically.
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
	defer func() { _ = st.Close() }()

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

	projection := worldmodel.NewProjection()
	if err := projection.Load(ctx, db); err != nil {
		return nil, err
	}
	bus := events.NewBus()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	dispatcher := events.NewDispatcher(st, bus, 5*time.Millisecond, logger, projection.HandleEvent)
	dctx, cancelDispatcher := context.WithCancel(ctx)
	dispatcherDone := make(chan struct{})
	go func() {
		defer close(dispatcherDone)
		dispatcher.Run(dctx)
	}()
	var stopOnce sync.Once
	stopDispatcher := func() {
		stopOnce.Do(func() {
			cancelDispatcher()
			<-dispatcherDone
		})
	}
	defer stopDispatcher()

	const maxLatencySamples = 200_000
	var latencies []time.Duration
	var latencyMu sync.Mutex
	var totalCreated, totalFailed int64
	var totalTaskCreateMS, totalDrainMS int64
	var firstErrMu sync.Mutex
	var firstErr string
	var peakHeap uint64
	var peakDatabase int64
	var cycles int
	lastProgress := time.Time{}
	deadline := time.Time{}
	if cfg.Duration > 0 {
		deadline = time.Now().Add(cfg.Duration)
	}

	queryOutboxCounts := func() (eventsCount, published int64) {
		_ = db.QueryRowContext(ctx, `SELECT COUNT(1) FROM outbox`).Scan(&eventsCount)
		_ = db.QueryRowContext(ctx, `SELECT COUNT(1) FROM outbox WHERE published_at IS NOT NULL`).Scan(&published)
		return eventsCount, published
	}
	emitProgress := func(force bool) {
		if cfg.Progress == nil {
			return
		}
		nowT := time.Now()
		if !force && !lastProgress.IsZero() && nowT.Sub(lastProgress) < cfg.ProgressInterval {
			return
		}
		lastProgress = nowT
		var ms runtime.MemStats
		runtime.ReadMemStats(&ms)
		if ms.HeapAlloc > peakHeap {
			peakHeap = ms.HeapAlloc
		}
		dbBytes := databaseBytes(dir)
		if dbBytes > peakDatabase {
			peakDatabase = dbBytes
		}
		evCount, published := queryOutboxCounts()
		tps := 0.0
		if totalTaskCreateMS > 0 {
			tps = float64(totalCreated) / (float64(totalTaskCreateMS) / 1000.0)
		}
		cfg.Progress(Progress{
			ElapsedMS: time.Since(start).Milliseconds(), Cycles: cycles,
			TasksRequested: cycles * cfg.Tasks, TasksCreated: totalCreated, TasksFailed: totalFailed,
			OutboxEvents: evCount, OutboxPublished: published, DatabaseBytes: dbBytes,
			HeapAllocBytes: ms.HeapAlloc, TasksPerSecond: tps,
		})
	}

	type job struct {
		index int
		sid   string
	}
	for {
		cycles++
		var created, failed atomic.Int64
		cycleLat := make([]time.Duration, 0, cfg.Tasks)
		var cycleLatMu sync.Mutex
		jobs := make(chan job)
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
				cycleLatMu.Lock()
				cycleLat = append(cycleLat, localLat...)
				cycleLatMu.Unlock()
			}()
		}
		aborted := false
		for i := 0; i < cfg.Tasks; i++ {
			select {
			case <-ctx.Done():
				aborted = true
			case jobs <- job{index: i, sid: sessionIDs[i%len(sessionIDs)]}:
			}
			if aborted {
				break
			}
		}
		close(jobs)
		wg.Wait()
		if aborted {
			stopDispatcher()
			return nil, ctx.Err()
		}
		totalCreated += created.Load()
		totalFailed += failed.Load()
		totalTaskCreateMS += time.Since(taskStart).Milliseconds()
		latencyMu.Lock()
		latencies = mergeLatencyWindow(latencies, cycleLat, maxLatencySamples)
		latencyMu.Unlock()

		// Drain the outbox through the real dispatcher/projection pipeline
		// after each cycle so long runs keep published lag bounded.
		drainStart := time.Now()
		outboxDeadline := time.Now().Add(cfg.OutboxTimeout)
		for {
			var unpublished int64
			if err := db.QueryRowContext(ctx, `SELECT COUNT(1) FROM outbox WHERE published_at IS NULL`).Scan(&unpublished); err != nil {
				stopDispatcher()
				return nil, err
			}
			if unpublished == 0 {
				break
			}
			if time.Now().After(outboxDeadline) {
				stopDispatcher()
				return nil, fmt.Errorf("soak: outbox drain timed out with %d unpublished events", unpublished)
			}
			select {
			case <-ctx.Done():
				stopDispatcher()
				return nil, ctx.Err()
			case <-time.After(5 * time.Millisecond):
			}
		}
		totalDrainMS += time.Since(drainStart).Milliseconds()
		emitProgress(false)

		if cfg.Duration <= 0 {
			break
		}
		if !time.Now().Before(deadline) {
			break
		}
		select {
		case <-ctx.Done():
			stopDispatcher()
			return nil, ctx.Err()
		default:
		}
	}
	stopDispatcher()

	m.Cycles = cycles
	m.TasksRequested = cycles * cfg.Tasks
	m.TasksCreated = int(totalCreated)
	m.TasksFailed = int(totalFailed)
	m.TaskCreateMS = totalTaskCreateMS
	m.OutboxDrainMS = totalDrainMS
	m.FirstError = firstErr
	if totalTaskCreateMS > 0 {
		m.TasksPerSecond = float64(totalCreated) / (float64(totalTaskCreateMS) / 1000.0)
	}
	latencyMu.Lock()
	sortedLat := append([]time.Duration(nil), latencies...)
	latencyMu.Unlock()
	sort.Slice(sortedLat, func(i, j int) bool { return sortedLat[i] < sortedLat[j] })
	m.LatencySamples = len(sortedLat)
	m.P50LatencyMS = percentile(sortedLat, 0.50)
	m.P95LatencyMS = percentile(sortedLat, 0.95)
	m.P99LatencyMS = percentile(sortedLat, 0.99)
	var totalOutbox, publishedOutbox int
	_ = db.QueryRowContext(ctx, `SELECT COUNT(1) FROM outbox`).Scan(&totalOutbox)
	_ = db.QueryRowContext(ctx, `SELECT COUNT(1) FROM outbox WHERE published_at IS NOT NULL`).Scan(&publishedOutbox)
	m.OutboxEvents = totalOutbox
	m.OutboxPublished = publishedOutbox
	m.DatabaseBytes = databaseBytes(dir)
	if m.DatabaseBytes > peakDatabase {
		peakDatabase = m.DatabaseBytes
	}
	m.PeakDatabaseBytes = peakDatabase
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	m.HeapAllocBytes = ms.HeapAlloc
	if ms.HeapAlloc > peakHeap {
		peakHeap = ms.HeapAlloc
	}
	m.PeakHeapBytes = peakHeap
	m.TotalMS = time.Since(start).Milliseconds()
	if cfg.Duration > 0 {
		emitProgress(true)
	}
	return m, nil
}
