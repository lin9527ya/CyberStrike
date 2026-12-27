-- 0004_m3_edge.sql — M3 edge nodes, L1 shaping profiles, endpoint migration,
-- segregated PKI serials and edge telemetry.

ALTER TABLE listeners ADD COLUMN edge_gate_key BLOB NOT NULL DEFAULT X'';
ALTER TABLE listeners ADD COLUMN endpoint_generation INTEGER NOT NULL DEFAULT 1;
UPDATE listeners SET edge_gate_key = randomblob(32) WHERE length(edge_gate_key) = 0;

CREATE TABLE edge_nodes (
    edge_id         TEXT PRIMARY KEY,
    name            TEXT NOT NULL,
    host            TEXT NOT NULL DEFAULT '',
    status          TEXT NOT NULL DEFAULT 'ACTIVE',
    cert_serial     TEXT NOT NULL UNIQUE,
    cert_not_after  INTEGER NOT NULL,
    created_at      INTEGER NOT NULL,
    revoked_at      INTEGER NOT NULL DEFAULT 0,
    last_seen_at    INTEGER NOT NULL DEFAULT 0,
    telemetry_json  TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE shaping_profiles (
    profile_id      TEXT NOT NULL,
    version         INTEGER NOT NULL,
    listener_id     TEXT NOT NULL,
    spec_json       TEXT NOT NULL,
    active          INTEGER NOT NULL DEFAULT 1,
    created_at      INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL,
    PRIMARY KEY (profile_id, version)
);
CREATE INDEX idx_shaping_profiles_listener ON shaping_profiles(listener_id, active);

CREATE TABLE listener_endpoints (
    listener_id     TEXT NOT NULL,
    uri             TEXT NOT NULL,
    transport       TEXT NOT NULL DEFAULT 'edge',
    priority        INTEGER NOT NULL DEFAULT 0,
    not_before_at   INTEGER NOT NULL DEFAULT 0,
    expires_at      INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (listener_id, uri)
);

CREATE TABLE pki_certificates (
    serial          TEXT PRIMARY KEY,
    domain          TEXT NOT NULL,
    role            TEXT NOT NULL DEFAULT '',
    common_name     TEXT NOT NULL DEFAULT '',
    not_after       INTEGER NOT NULL,
    revoked_at      INTEGER NOT NULL DEFAULT 0,
    created_at      INTEGER NOT NULL
);
CREATE INDEX idx_pki_certificates_domain ON pki_certificates(domain, revoked_at);

CREATE TABLE edge_telemetry (
    edge_id         TEXT PRIMARY KEY,
    telemetry_json  TEXT NOT NULL DEFAULT '{}',
    updated_at      INTEGER NOT NULL
);
