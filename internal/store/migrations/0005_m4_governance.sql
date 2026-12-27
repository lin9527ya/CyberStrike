-- 0005_m4_governance.sql — M4 policy/HITL/envelope/lease governance loop.

ALTER TABLE tasks ADD COLUMN policy_verdict_json TEXT NOT NULL DEFAULT '{}';
ALTER TABLE session_leases ADD COLUMN holder_kind TEXT NOT NULL DEFAULT 'HUMAN';

CREATE TABLE approvals (
    approval_id     TEXT PRIMARY KEY,
    task_id         TEXT NOT NULL UNIQUE,
    session_id      TEXT NOT NULL,
    capability_id   TEXT NOT NULL,
    state           TEXT NOT NULL DEFAULT 'PENDING',
    requested_by    TEXT NOT NULL DEFAULT '',
    requested_at    INTEGER NOT NULL,
    decided_by      TEXT NOT NULL DEFAULT '',
    decided_at      INTEGER NOT NULL DEFAULT 0,
    reason          TEXT NOT NULL DEFAULT ''
);
CREATE INDEX idx_approvals_state ON approvals(state, requested_at);

CREATE TABLE envelopes (
    envelope_id             TEXT PRIMARY KEY,
    issued_by               TEXT NOT NULL,
    vrf_id                  TEXT NOT NULL,
    target_entity_ids_json  TEXT NOT NULL DEFAULT '[]',
    target_cidrs_json       TEXT NOT NULL DEFAULT '[]',
    capability_ids_json     TEXT NOT NULL DEFAULT '[]',
    intent_tags_json        TEXT NOT NULL DEFAULT '[]',
    max_noise_tier          INTEGER NOT NULL DEFAULT 0,
    risk_budget             INTEGER NOT NULL DEFAULT 0,
    risk_spent              INTEGER NOT NULL DEFAULT 0,
    roe_version             TEXT NOT NULL DEFAULT '',
    policy_version          TEXT NOT NULL DEFAULT '',
    status                  TEXT NOT NULL DEFAULT 'ACTIVE',
    reason                  TEXT NOT NULL DEFAULT '',
    issued_at               INTEGER NOT NULL,
    expires_at              INTEGER NOT NULL
);
CREATE INDEX idx_envelopes_status ON envelopes(status, vrf_id);

CREATE TABLE control_outbox (
    queue_id        INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id      TEXT NOT NULL,
    kind            TEXT NOT NULL,
    task_id         TEXT NOT NULL DEFAULT '',
    payload_blob    BLOB NOT NULL,
    created_at      INTEGER NOT NULL,
    sent_at         INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX idx_control_outbox_pending ON control_outbox(session_id, sent_at);
