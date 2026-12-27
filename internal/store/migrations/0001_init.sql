-- 0001_init.sql — core world model, task ledger, outbox and audit skeleton.
-- All timestamps are Unix milliseconds (INTEGER). IDs are ULIDs or SHA-256 hex.

-- ---------------------------------------------------------------------------
-- World model layer 1: append-only raw observations
-- ---------------------------------------------------------------------------
CREATE TABLE observations (
    obs_id             TEXT PRIMARY KEY,
    vrf_id             TEXT NOT NULL,
    entity_type        INTEGER NOT NULL,
    anchor_type        TEXT NOT NULL,
    anchor_value       TEXT NOT NULL,
    claim_key          TEXT NOT NULL,
    claim_value        BLOB NOT NULL,
    taint_level        INTEGER NOT NULL,
    verification       INTEGER NOT NULL,
    source_kind        INTEGER NOT NULL,
    source_task_id     TEXT NOT NULL DEFAULT '',
    source_session_id  TEXT NOT NULL DEFAULT '',
    artifact_id        TEXT NOT NULL DEFAULT '',
    observed_at        INTEGER NOT NULL,
    expires_at         INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX idx_observations_anchor ON observations(vrf_id, anchor_type, anchor_value);
CREATE INDEX idx_observations_task ON observations(source_task_id);

CREATE TRIGGER observations_no_update
BEFORE UPDATE ON observations
BEGIN
    SELECT RAISE(ABORT, 'observations are append-only');
END;
CREATE TRIGGER observations_no_delete
BEFORE DELETE ON observations
BEGIN
    SELECT RAISE(ABORT, 'observations are append-only');
END;

-- ---------------------------------------------------------------------------
-- World model layer 2: reversible resolution ledger
-- ---------------------------------------------------------------------------
CREATE TABLE entity_anchors (
    vrf_id         TEXT NOT NULL,
    anchor_type    TEXT NOT NULL,
    anchor_value   TEXT NOT NULL,
    entity_id      TEXT NOT NULL,
    is_poisoned    INTEGER NOT NULL DEFAULT 0,
    manual_locked  INTEGER NOT NULL DEFAULT 0,
    updated_at     INTEGER NOT NULL,
    PRIMARY KEY (vrf_id, anchor_type, anchor_value)
);
CREATE INDEX idx_entity_anchors_entity ON entity_anchors(entity_id);

-- ---------------------------------------------------------------------------
-- World model layer 3: canonical projection
-- ---------------------------------------------------------------------------
CREATE TABLE canonical_nodes (
    entity_id        TEXT PRIMARY KEY,
    entity_type      INTEGER NOT NULL,
    vrf_id           TEXT NOT NULL,
    epoch            INTEGER NOT NULL DEFAULT 1,
    status           TEXT NOT NULL DEFAULT 'ACTIVE',
    superseded_by    TEXT NOT NULL DEFAULT '[]',
    roe_scope        TEXT NOT NULL DEFAULT 'IN_SCOPE',
    deception_score  INTEGER NOT NULL DEFAULT 0,
    state_dirty      INTEGER NOT NULL DEFAULT 0,
    props_json       TEXT NOT NULL,
    version_seq      INTEGER NOT NULL,
    updated_at       INTEGER NOT NULL
);
CREATE INDEX idx_canonical_nodes_type_vrf ON canonical_nodes(entity_type, vrf_id);

CREATE TABLE canonical_edges (
    edge_id          TEXT PRIMARY KEY,
    src_entity_id    TEXT NOT NULL,
    dst_entity_id    TEXT NOT NULL,
    edge_type        TEXT NOT NULL,
    verification     INTEGER NOT NULL,
    opsec_cost       INTEGER NOT NULL DEFAULT 10,
    props_json       TEXT NOT NULL DEFAULT '{}',
    last_verified    INTEGER NOT NULL,
    expires_at       INTEGER,
    version_seq      INTEGER NOT NULL
);
CREATE INDEX idx_edges_src ON canonical_edges(src_entity_id, edge_type);
CREATE INDEX idx_edges_dst ON canonical_edges(dst_entity_id, edge_type);

CREATE TABLE world_meta (
    id          INTEGER PRIMARY KEY CHECK (id = 1),
    version_seq INTEGER NOT NULL DEFAULT 0
);
INSERT INTO world_meta (id, version_seq) VALUES (1, 0);

-- ---------------------------------------------------------------------------
-- Live execution state (not part of the cognitive graph)
-- ---------------------------------------------------------------------------
CREATE TABLE sessions (
    session_id     TEXT PRIMARY KEY,
    entity_id      TEXT NOT NULL,
    implant_uuid   TEXT NOT NULL,
    vrf_id         TEXT NOT NULL,
    host_entity_id TEXT NOT NULL DEFAULT '',
    kind           TEXT NOT NULL DEFAULT 'IMPLANT',
    state          TEXT NOT NULL DEFAULT 'ONLINE',
    sleep_sec      INTEGER NOT NULL DEFAULT 60,
    jitter_pct     INTEGER NOT NULL DEFAULT 20,
    last_seen_at   INTEGER NOT NULL,
    created_at     INTEGER NOT NULL,
    revoked        INTEGER NOT NULL DEFAULT 0,
    metadata_json  TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX idx_sessions_state ON sessions(state);
CREATE INDEX idx_sessions_implant ON sessions(implant_uuid);

-- ---------------------------------------------------------------------------
-- Task state machine ledger and leases
-- ---------------------------------------------------------------------------
CREATE TABLE tasks (
    task_id             TEXT PRIMARY KEY,
    idempotency_key     TEXT NOT NULL UNIQUE,
    session_id          TEXT NOT NULL,
    target_entity_id    TEXT NOT NULL DEFAULT '',
    precondition_json   TEXT NOT NULL DEFAULT '{}',
    actor_id            TEXT NOT NULL,
    actor_kind          TEXT NOT NULL DEFAULT 'HUMAN',
    actor_priority      INTEGER NOT NULL,
    fencing_token       INTEGER NOT NULL DEFAULT 0,
    capability_id       TEXT NOT NULL,
    capability_version  TEXT NOT NULL DEFAULT '',
    delivery_semantics  TEXT NOT NULL,
    params_blob         BLOB NOT NULL,
    params_type         TEXT NOT NULL DEFAULT '',
    state               TEXT NOT NULL,
    error_code          TEXT NOT NULL DEFAULT '',
    error_detail        TEXT NOT NULL DEFAULT '',
    result_artifact_id  TEXT NOT NULL DEFAULT '',
    approval_id         TEXT NOT NULL DEFAULT '',
    envelope_id         TEXT NOT NULL DEFAULT '',
    trace_id            TEXT NOT NULL DEFAULT '',
    deadline_at         INTEGER NOT NULL,
    version             INTEGER NOT NULL DEFAULT 1,
    created_at          INTEGER NOT NULL,
    updated_at          INTEGER NOT NULL
);
CREATE INDEX idx_tasks_session_state ON tasks(session_id, state);
CREATE INDEX idx_tasks_state ON tasks(state);

CREATE TABLE task_transitions (
    transition_id  TEXT PRIMARY KEY,
    task_id        TEXT NOT NULL,
    from_state     TEXT NOT NULL,
    to_state       TEXT NOT NULL,
    reason         TEXT NOT NULL DEFAULT '',
    actor_id       TEXT NOT NULL DEFAULT '',
    trace_id       TEXT NOT NULL DEFAULT '',
    occurred_at    INTEGER NOT NULL
);
CREATE INDEX idx_task_transitions_task ON task_transitions(task_id, occurred_at);

CREATE TABLE session_leases (
    session_id       TEXT PRIMARY KEY,
    lock_mode        TEXT NOT NULL DEFAULT 'FREE',
    holder_id        TEXT NOT NULL DEFAULT '',
    holder_priority  INTEGER NOT NULL DEFAULT 99,
    fencing_token    INTEGER NOT NULL DEFAULT 1,
    lease_phase      TEXT NOT NULL DEFAULT 'IDLE',
    bound_task_id    TEXT NOT NULL DEFAULT '',
    expires_at       INTEGER NOT NULL DEFAULT 0,
    updated_at       INTEGER NOT NULL
);

CREATE TABLE target_rate_locks (
    lock_key            TEXT PRIMARY KEY,
    active_holder_id    TEXT NOT NULL DEFAULT '',
    window_start_at     INTEGER NOT NULL,
    window_req_count    INTEGER NOT NULL DEFAULT 0,
    max_req_per_window  INTEGER NOT NULL,
    expires_at          INTEGER NOT NULL
);

-- ---------------------------------------------------------------------------
-- Event outbox, audit ledger, blob index, capability and policy registries
-- ---------------------------------------------------------------------------
CREATE TABLE outbox (
    seq             INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id        TEXT NOT NULL UNIQUE,
    topic           TEXT NOT NULL,
    aggregate_type  TEXT NOT NULL,
    aggregate_id    TEXT NOT NULL,
    payload         BLOB NOT NULL,
    trace_id        TEXT NOT NULL DEFAULT '',
    created_at      INTEGER NOT NULL,
    published_at    INTEGER
);
CREATE INDEX idx_outbox_unpublished ON outbox(seq) WHERE published_at IS NULL;

CREATE TABLE audit_ledger (
    audit_id     TEXT PRIMARY KEY,
    trace_id     TEXT NOT NULL DEFAULT '',
    actor_kind   TEXT NOT NULL,
    actor_id     TEXT NOT NULL,
    action       TEXT NOT NULL,
    target_type  TEXT NOT NULL DEFAULT '',
    target_id    TEXT NOT NULL DEFAULT '',
    detail_json  TEXT NOT NULL DEFAULT '{}',
    created_at   INTEGER NOT NULL
);
CREATE INDEX idx_audit_trace ON audit_ledger(trace_id);
CREATE INDEX idx_audit_target ON audit_ledger(target_type, target_id);

CREATE TABLE blobs (
    artifact_id         TEXT PRIMARY KEY,
    size_bytes          INTEGER NOT NULL,
    mime_type           TEXT NOT NULL DEFAULT '',
    storage_path        TEXT NOT NULL,
    summary             TEXT NOT NULL DEFAULT '',
    parse_status        TEXT NOT NULL DEFAULT 'PENDING',
    created_by_task_id  TEXT NOT NULL DEFAULT '',
    created_at          INTEGER NOT NULL
);

CREATE TABLE capability_manifests (
    capability_id    TEXT NOT NULL,
    version          TEXT NOT NULL,
    manifest_blob    BLOB NOT NULL,
    manifest_sha256  TEXT NOT NULL,
    signature        BLOB NOT NULL DEFAULT X'',
    created_at       INTEGER NOT NULL,
    PRIMARY KEY (capability_id, version)
);

CREATE TABLE policy_bundles (
    policy_version_hash  TEXT PRIMARY KEY,
    bundle_yaml          TEXT NOT NULL,
    active               INTEGER NOT NULL DEFAULT 0,
    loaded_at            INTEGER NOT NULL
);
