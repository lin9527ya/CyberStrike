-- P1/M13 persistence: async BOF job ledger so terminal history survives a
-- Teamserver restart and active jobs can be reconciled/recovered.
CREATE TABLE async_bof_jobs (
    job_id       TEXT PRIMARY KEY,
    session_id   TEXT NOT NULL,
    vrf_id       TEXT NOT NULL DEFAULT '',
    entry        TEXT NOT NULL DEFAULT '',
    state        TEXT NOT NULL,
    operator     TEXT NOT NULL DEFAULT '',
    trace_id     TEXT NOT NULL DEFAULT '',
    output_bytes INTEGER NOT NULL DEFAULT 0,
    error        TEXT NOT NULL DEFAULT '',
    started_at   INTEGER NOT NULL,
    updated_at   INTEGER NOT NULL,
    finished_at  INTEGER NOT NULL DEFAULT 0,
    deadline_at  INTEGER NOT NULL DEFAULT 0,
    params_json  TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX idx_async_bof_jobs_session ON async_bof_jobs(session_id, state);
CREATE INDEX idx_async_bof_jobs_finished ON async_bof_jobs(finished_at);
