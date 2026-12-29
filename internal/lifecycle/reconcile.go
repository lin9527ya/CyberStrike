// Package lifecycle provides the time-driven control-plane reconciler for
// session liveness, task convergence and lease expiry.
package lifecycle

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"time"

	"github.com/cyberstrike/cyberstrike/internal/hbpolicy"
	"github.com/cyberstrike/cyberstrike/internal/store"
	"github.com/cyberstrike/cyberstrike/internal/task"
)

const (
	DefaultInterval     = 15 * time.Second
	DefaultOfflineGrace = 30 * time.Second
	DefaultLostGrace    = 30 * time.Minute
)

// Config controls how often reconciliation runs and how much slack a session
// gets beyond its advertised sleep interval before it is offline or lost.
type Config struct {
	Interval     time.Duration
	OfflineGrace time.Duration
	LostGrace    time.Duration
}

func (c Config) normalized() (Config, error) {
	if c.Interval == 0 {
		c.Interval = DefaultInterval
	}
	if c.OfflineGrace == 0 {
		c.OfflineGrace = DefaultOfflineGrace
	}
	if c.LostGrace == 0 {
		c.LostGrace = DefaultLostGrace
	}
	if c.Interval <= 0 || c.OfflineGrace < 0 || c.LostGrace < 0 {
		return c, errors.New("lifecycle: interval must be positive and graces must be non-negative")
	}
	if c.LostGrace < c.OfflineGrace {
		return c, errors.New("lifecycle: session lost grace must be >= offline grace")
	}
	return c, nil
}

// Report summarizes one reconciliation tick.
type Report struct {
	ExpiredLeases   int
	ExpiredTasks    int
	SessionsOffline int
	SessionsLost    int
	TasksCancelled  int
	TasksUncertain  int
	LeasesReclaimed int
	OnlineSessions  int
}

// Reconciler owns the periodic lifecycle scan. It serializes its own ticks
// and relies on the store's single writer for coordination with poll traffic.
type Reconciler struct {
	store  *store.Store
	tasks  *task.Engine
	cfg    Config
	logger *slog.Logger
	now    func() time.Time
}

func New(st *store.Store, tasks *task.Engine, cfg Config, logger *slog.Logger) (*Reconciler, error) {
	normalized, err := cfg.normalized()
	if err != nil {
		return nil, err
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &Reconciler{
		store: st, tasks: tasks, cfg: normalized, logger: logger,
		now: func() time.Time { return time.Now().UTC() },
	}, nil
}

// Run scans immediately on startup and then once per interval until canceled.
func (r *Reconciler) Run(ctx context.Context) {
	r.runTick(ctx)
	ticker := time.NewTicker(r.cfg.Interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			r.runTick(ctx)
		}
	}
}

func (r *Reconciler) runTick(ctx context.Context) {
	rep, err := r.Tick(ctx)
	if err != nil {
		if !errors.Is(err, context.Canceled) {
			r.logger.Warn("lifecycle reconcile completed with errors", "err", err)
		}
		return
	}
	if rep.ExpiredLeases+rep.ExpiredTasks+rep.SessionsOffline+rep.SessionsLost+
		rep.TasksCancelled+rep.TasksUncertain+rep.LeasesReclaimed > 0 {
		r.logger.Debug("lifecycle reconcile",
			"expired_leases", rep.ExpiredLeases, "expired_tasks", rep.ExpiredTasks,
			"sessions_offline", rep.SessionsOffline, "sessions_lost", rep.SessionsLost,
			"tasks_cancelled", rep.TasksCancelled, "tasks_uncertain", rep.TasksUncertain,
			"leases_reclaimed", rep.LeasesReclaimed)
	}
}

// Tick runs one complete reconciliation pass. Individual session failures are
// logged and retried on the next tick without blocking other sessions.
func (r *Reconciler) Tick(ctx context.Context) (Report, error) {
	now := r.now()
	var rep Report
	var errs []error
	if n, err := r.tasks.ExpireLeases(ctx, now); err != nil {
		errs = append(errs, fmt.Errorf("expire leases: %w", err))
	} else {
		rep.ExpiredLeases = n
	}
	if n, err := r.markOfflineSessions(ctx, now); err != nil {
		errs = append(errs, fmt.Errorf("mark offline: %w", err))
	} else {
		rep.SessionsOffline = n
	}
	if n, err := r.tasks.ExpireOverdueTasks(ctx, now); err != nil {
		errs = append(errs, fmt.Errorf("expire tasks: %w", err))
	} else {
		rep.ExpiredTasks = n
	}
	sessions, err := r.loadSessions(ctx)
	if err != nil {
		errs = append(errs, fmt.Errorf("load sessions: %w", err))
		return rep, errors.Join(errs...)
	}
	for _, s := range sessions {
		switch s.state {
		case "ONLINE":
			rep.OnlineSessions++
			if err := r.tasks.ProbeOverdue(ctx, s.sessionID, now); err != nil {
				errs = append(errs, fmt.Errorf("probe %s: %w", s.sessionID, err))
			}
		case "SUSPENDED_OFFLINE":
			if s.lostAt != 0 {
				continue
			}
			// Only in-window idle time counts: time spent outside the work
			// window never advances a session towards "lost".
			if r.activeIdleMS(s, now) < r.expectedIntervalMS(s)+r.cfg.LostGrace.Milliseconds() {
				continue
			}
			res, err := r.tasks.ConvergeLostSession(ctx, s.sessionID, now)
			if err != nil {
				errs = append(errs, fmt.Errorf("converge lost %s: %w", s.sessionID, err))
				continue
			}
			if res.Converged {
				rep.SessionsLost++
				rep.TasksCancelled += res.CancelledTasks
				rep.TasksUncertain += res.UncertainTasks
				if res.LeaseReclaimed {
					rep.LeasesReclaimed++
				}
			}
		}
	}
	return rep, errors.Join(errs...)
}

type sessionSnapshot struct {
	sessionID    string
	state        string
	parentID     string
	lastSeen     int64
	sleepSec     int64
	jitterPct    int64
	offlineSince int64
	lostAt       int64
	hbSleep      uint32
	hbJitter     uint32
	hbWindow     string
	hbGen        uint32
	hbTail       uint32
}

// override returns the effective operator override for the snapshot.
func (s sessionSnapshot) override() hbpolicy.Override {
	return hbpolicy.Override{Generation: s.hbGen, SleepSec: s.hbSleep, JitterPct: s.hbJitter, WorkWindow: s.hbWindow, LongTailPct: s.hbTail}
}

// workWindowSpec is the active work window, empty when no override applies.
func (s sessionSnapshot) workWindowSpec() string {
	if s.override().Active() {
		return s.hbWindow
	}
	return ""
}

func (r *Reconciler) expectedIntervalMS(s sessionSnapshot) int64 {
	repSleep, repJitter := s.sleepSec, s.jitterPct
	if repSleep < 0 {
		repSleep = 0
	}
	if repJitter < 0 {
		repJitter = 0
	}
	override := s.override()
	effSleep, effJitter := override.Effective(uint32(repSleep), uint32(repJitter))
	effTail := override.EffectiveLongTail()
	return hbpolicy.MaxInterval(effSleep, effJitter, effTail).Milliseconds()
}

// activeIdleMS is the time since lastSeen that falls inside the work window.
// Outside an operator work window the value stops growing, so neither offline
// nor lost transitions fire while the implant is supposed to be asleep.
func (r *Reconciler) activeIdleMS(s sessionSnapshot, now time.Time) int64 {
	if s.lastSeen <= 0 {
		return 0
	}
	from := time.UnixMilli(s.lastSeen).UTC()
	if !now.After(from) {
		return 0
	}
	return hbpolicy.ActiveElapsed(s.workWindowSpec(), from, now).Milliseconds()
}

func (r *Reconciler) loadSessions(ctx context.Context) ([]sessionSnapshot, error) {
	rows, err := r.store.DB().QueryContext(ctx, `
SELECT session_id, state, parent_session_id, last_seen_at, sleep_sec, jitter_pct, offline_since, lost_at,
       hb_sleep_sec, hb_jitter_pct, hb_work_window, hb_generation, hb_long_tail_pct
FROM sessions WHERE state != 'CLOSED' ORDER BY session_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []sessionSnapshot
	for rows.Next() {
		var s sessionSnapshot
		if err := rows.Scan(&s.sessionID, &s.state, &s.parentID, &s.lastSeen, &s.sleepSec,
			&s.jitterPct, &s.offlineSince, &s.lostAt,
			&s.hbSleep, &s.hbJitter, &s.hbWindow, &s.hbGen, &s.hbTail); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// markOfflineSessions marks timed-out sessions offline and propagates the
// suspension through P2P descendants that have not contacted the server since
// their parent went offline.
func (r *Reconciler) markOfflineSessions(ctx context.Context, now time.Time) (int, error) {
	sessions, err := r.loadSessions(ctx)
	if err != nil {
		return 0, err
	}
	byID := make(map[string]sessionSnapshot, len(sessions))
	children := map[string][]string{}
	var directIDs []string
	cutoffs := map[string]int64{}
	for _, s := range sessions {
		byID[s.sessionID] = s
		if s.parentID != "" {
			children[s.parentID] = append(children[s.parentID], s.sessionID)
		}
		if s.state == "ONLINE" && r.activeIdleMS(s, now) >= r.expectedIntervalMS(s)+r.cfg.OfflineGrace.Milliseconds() {
			directIDs = append(directIDs, s.sessionID)
			// Guard below with the exact last_seen_at we evaluated: a poll
			// that landed after loadSessions must not be overridden.
			cutoffs[s.sessionID] = s.lastSeen
		}
	}
	sort.Strings(directIDs)
	for parent := range children {
		sort.Strings(children[parent])
	}
	type queueItem struct {
		sessionID string
		cutoff    int64
	}
	var queue []queueItem
	for _, s := range sessions {
		if s.state != "SUSPENDED_OFFLINE" {
			continue
		}
		cutoff := s.offlineSince
		if cutoff == 0 {
			cutoff = s.lastSeen
		}
		queue = append(queue, queueItem{sessionID: s.sessionID, cutoff: cutoff})
	}
	nowMS := now.UnixMilli()
	count := 0
	err = r.store.Write(ctx, func(tx *sql.Tx) error {
		for _, sessionID := range directIDs {
			res, err := tx.ExecContext(ctx, `
UPDATE sessions SET state = 'SUSPENDED_OFFLINE', offline_since = ?, lost_at = 0
WHERE session_id = ? AND state = 'ONLINE' AND last_seen_at = ?`,
				nowMS, sessionID, cutoffs[sessionID])
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n != 1 {
				continue
			}
			if err := r.appendOfflineEvent(ctx, tx, sessionID, "heartbeat_timeout", byID[sessionID], now); err != nil {
				return err
			}
			count++
			queue = append(queue, queueItem{sessionID: sessionID, cutoff: nowMS})
		}
		for len(queue) > 0 {
			item := queue[0]
			queue = queue[1:]
			for _, childID := range children[item.sessionID] {
				child, ok := byID[childID]
				if !ok {
					continue
				}
				if child.state == "SUSPENDED_OFFLINE" {
					// Its own suspension is already a seed in the initial queue.
					continue
				}
				if child.state != "ONLINE" || child.lastSeen > item.cutoff {
					continue
				}
				res, err := tx.ExecContext(ctx, `
UPDATE sessions SET state = 'SUSPENDED_OFFLINE', offline_since = ?, lost_at = 0
WHERE session_id = ? AND state = 'ONLINE' AND last_seen_at = ?`, nowMS, childID, child.lastSeen)
				if err != nil {
					return err
				}
				if n, _ := res.RowsAffected(); n != 1 {
					continue
				}
				if err := r.appendOfflineEvent(ctx, tx, childID, "parent_offline", child, now); err != nil {
					return err
				}
				count++
				queue = append(queue, queueItem{sessionID: childID, cutoff: nowMS})
			}
		}
		return nil
	})
	return count, err
}

func (r *Reconciler) appendOfflineEvent(ctx context.Context, tx *sql.Tx, sessionID, reason string,
	s sessionSnapshot, now time.Time) error {
	payload := map[string]any{
		"session_id": sessionID, "parent_session_id": s.parentID, "reason": reason,
		"offline_since": now.UnixMilli(), "last_seen_at": s.lastSeen, "state": "SUSPENDED_OFFLINE",
	}
	raw, _ := json.Marshal(payload)
	if _, err := store.AppendOutbox(ctx, tx, "session.offline", "session", sessionID, "", raw, now.UnixMilli()); err != nil {
		return err
	}
	return store.AppendAudit(ctx, tx, "", "SYSTEM", "lifecycle", "session.offline", "session", sessionID,
		raw, now.UnixMilli())
}
