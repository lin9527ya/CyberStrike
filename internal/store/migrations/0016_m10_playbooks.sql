-- 0016_m10_playbooks.sql — M10 governed custom playbooks and persistent run ledger.
-- Built-in playbooks stay in code; operator-authored definitions and every
-- executed run (summary + per-step results, trace-linked) are persisted here.
CREATE TABLE playbooks (
    id              TEXT PRIMARY KEY,
    name            TEXT NOT NULL,
    description     TEXT NOT NULL DEFAULT '',
    error_policy    TEXT NOT NULL DEFAULT 'continue_on_error',
    max_noise_tier  INTEGER NOT NULL DEFAULT 0,
    definition_json TEXT NOT NULL,
    updated_at      INTEGER NOT NULL
);

CREATE TABLE playbook_runs (
    run_id        TEXT PRIMARY KEY,
    playbook_id   TEXT NOT NULL,
    session_id    TEXT NOT NULL,
    trace_id      TEXT NOT NULL,
    actor_kind    TEXT NOT NULL DEFAULT 'HUMAN',
    actor_id      TEXT NOT NULL DEFAULT 'operator',
    submitted     INTEGER NOT NULL DEFAULT 0,
    failed        INTEGER NOT NULL DEFAULT 0,
    skipped       INTEGER NOT NULL DEFAULT 0,
    run_json      TEXT NOT NULL,
    started_at    INTEGER NOT NULL,
    finished_at   INTEGER NOT NULL
);

CREATE INDEX idx_playbook_runs_playbook ON playbook_runs(playbook_id, started_at DESC);
CREATE INDEX idx_playbook_runs_trace ON playbook_runs(trace_id);
