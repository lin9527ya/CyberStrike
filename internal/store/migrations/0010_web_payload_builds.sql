-- 0010_web_payload_builds.sql — Web operator payload build records. Binaries
-- remain content-addressed in the blob store; this table only keeps metadata
-- and the download handle.
CREATE TABLE web_payload_builds (
    build_id       TEXT PRIMARY KEY,
    payload_id     TEXT NOT NULL DEFAULT '',
    implant_uuid   TEXT NOT NULL,
    listener_id    TEXT NOT NULL,
    name           TEXT NOT NULL,
    goos           TEXT NOT NULL,
    goarch         TEXT NOT NULL,
    ghost          INTEGER NOT NULL DEFAULT 0,
    artifact_id    TEXT NOT NULL,
    sha256         TEXT NOT NULL,
    size_bytes     INTEGER NOT NULL,
    created_at     INTEGER NOT NULL
);
CREATE INDEX idx_web_payload_builds_created ON web_payload_builds(created_at DESC);
