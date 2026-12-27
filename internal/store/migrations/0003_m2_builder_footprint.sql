-- 0003_m2_builder_footprint.sql — M2 builder lineage and cleanup ledger.

CREATE TABLE payloads (
    payload_id       TEXT PRIMARY KEY,
    implant_uuid     TEXT NOT NULL,
    listener_id      TEXT NOT NULL,
    name             TEXT NOT NULL DEFAULT '',
    sha256           TEXT NOT NULL,
    build_spec_json  TEXT NOT NULL DEFAULT '{}',
    kill_date_at     INTEGER NOT NULL DEFAULT 0,
    created_at       INTEGER NOT NULL
);
CREATE INDEX idx_payloads_implant ON payloads(implant_uuid);

CREATE TABLE footprints (
    footprint_id           TEXT PRIMARY KEY,
    session_id             TEXT NOT NULL,
    host_entity_id         TEXT NOT NULL DEFAULT '',
    task_id                TEXT NOT NULL,
    kind                   TEXT NOT NULL,
    target                 TEXT NOT NULL,
    cleanup_capability_id  TEXT NOT NULL,
    cleanup_params_json    TEXT NOT NULL,
    status                 TEXT NOT NULL DEFAULT 'PENDING_CLEANUP',
    created_at             INTEGER NOT NULL,
    cleaned_at             INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX idx_footprints_session_status ON footprints(session_id, status);
