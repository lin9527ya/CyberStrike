-- 0002_m1_core.sql — M1 control-plane core: listeners, implant identities and
-- result payload columns used by the walking-skeleton gateway/task engine.

CREATE TABLE listeners (
    listener_id         TEXT PRIMARY KEY,
    name                TEXT NOT NULL,
    kind                TEXT NOT NULL DEFAULT 'HTTP',
    url                 TEXT NOT NULL,
    vrf_id              TEXT NOT NULL,
    allowed_cidrs_json  TEXT NOT NULL DEFAULT '[]',
    status              TEXT NOT NULL DEFAULT 'ACTIVE',
    created_at          INTEGER NOT NULL,
    updated_at          INTEGER NOT NULL
);

CREATE TABLE implants (
    implant_uuid       TEXT PRIMARY KEY,
    key_id             TEXT NOT NULL UNIQUE,
    static_public_key  BLOB NOT NULL,
    listener_id        TEXT NOT NULL,
    name               TEXT NOT NULL DEFAULT '',
    profile_json       TEXT NOT NULL DEFAULT '{}',
    status             TEXT NOT NULL DEFAULT 'ACTIVE',
    created_at         INTEGER NOT NULL,
    revoked_at         INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX idx_implants_listener ON implants(listener_id);
CREATE INDEX idx_implants_static_key ON implants(static_public_key);

ALTER TABLE sessions ADD COLUMN listener_id TEXT NOT NULL DEFAULT '';
CREATE INDEX idx_sessions_listener ON sessions(listener_id);

ALTER TABLE tasks ADD COLUMN result_payload BLOB NOT NULL DEFAULT X'';
ALTER TABLE tasks ADD COLUMN result_payload_type TEXT NOT NULL DEFAULT '';
