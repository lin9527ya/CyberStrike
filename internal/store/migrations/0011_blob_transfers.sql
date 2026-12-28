-- 0011_blob_transfers.sql — M8-3 in-band blob transfer ledger. Chunk bytes
-- live in staging files until commit; this table only holds metadata and the
-- periodically checkpointed SACK bitmap so transfers resume across reconnects
-- and teamserver restarts without allocating SQLite writes per chunk.
CREATE TABLE blob_transfers (
    transfer_id      TEXT PRIMARY KEY,
    session_id       TEXT NOT NULL,
    task_id          TEXT NOT NULL DEFAULT '',
    kind             TEXT NOT NULL DEFAULT 'task_result',
    direction        TEXT NOT NULL DEFAULT 'UPLINK',
    state            TEXT NOT NULL,
    total_bytes      INTEGER NOT NULL DEFAULT 0,
    chunk_size       INTEGER NOT NULL,
    total_chunks     INTEGER NOT NULL DEFAULT 0,
    received_bytes   INTEGER NOT NULL DEFAULT 0,
    ack_bitmap       BLOB NOT NULL DEFAULT X'',
    payload_type     TEXT NOT NULL DEFAULT '',
    detail           TEXT NOT NULL DEFAULT '',
    error_code       INTEGER NOT NULL DEFAULT 0,
    expected_sha256  TEXT NOT NULL DEFAULT '',
    artifact_id      TEXT NOT NULL DEFAULT '',
    created_at       INTEGER NOT NULL,
    updated_at       INTEGER NOT NULL
);
CREATE INDEX idx_blob_transfers_session_state ON blob_transfers(session_id, state);
