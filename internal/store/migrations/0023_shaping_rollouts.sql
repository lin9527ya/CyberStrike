-- M9 shaping profile canary rollout state machine.
-- A rollout activates a candidate version alongside the baseline profiles
-- (edge dual-mount), pushes STAGE directives in-band to canary sessions, then
-- either commits (baseline profiles remain active until drain_until so old
-- sessions keep working, then are deactivated) or rolls back (candidate
-- deactivated, baseline profiles restored).
CREATE TABLE shaping_rollouts (
    rollout_id              TEXT PRIMARY KEY,
    listener_id             TEXT NOT NULL,
    profile_id              TEXT NOT NULL,
    candidate_version       INTEGER NOT NULL,
    baseline_json           TEXT NOT NULL DEFAULT '[]',
    step                    TEXT NOT NULL,
    status                  TEXT NOT NULL,
    canary_sessions_json    TEXT NOT NULL DEFAULT '[]',
    succeeded_sessions_json TEXT NOT NULL DEFAULT '[]',
    probe_failures          INTEGER NOT NULL DEFAULT 0,
    max_failures            INTEGER NOT NULL DEFAULT 2,
    probe_timeout_sec       INTEGER NOT NULL DEFAULT 60,
    drain_timeout_sec       INTEGER NOT NULL DEFAULT 60,
    last_error              TEXT NOT NULL DEFAULT '',
    reason                  TEXT NOT NULL DEFAULT '',
    operator_id             TEXT NOT NULL DEFAULT '',
    trace_id                TEXT NOT NULL DEFAULT '',
    created_at              INTEGER NOT NULL,
    updated_at              INTEGER NOT NULL,
    deadline_at             INTEGER NOT NULL DEFAULT 0,
    completed_at            INTEGER NOT NULL DEFAULT 0,
    drain_until             INTEGER NOT NULL DEFAULT 0,
    drained_at              INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX idx_shaping_rollouts_listener ON shaping_rollouts(listener_id, created_at DESC);
CREATE INDEX idx_shaping_rollouts_status ON shaping_rollouts(status, deadline_at);
CREATE UNIQUE INDEX idx_shaping_rollouts_one_active
    ON shaping_rollouts(listener_id) WHERE status = 'IN_PROGRESS';
