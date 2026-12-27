-- 0008_m4_shared_lease_holders.sql — multiple SHARED_READ lease holders per session.
CREATE TABLE session_lease_holders (
    session_id       TEXT NOT NULL,
    holder_id        TEXT NOT NULL,
    holder_priority  INTEGER NOT NULL,
    holder_kind      TEXT NOT NULL DEFAULT '',
    fencing_token    INTEGER NOT NULL,
    lease_phase      TEXT NOT NULL DEFAULT 'IDLE',
    bound_task_id    TEXT NOT NULL DEFAULT '',
    expires_at       INTEGER NOT NULL,
    updated_at       INTEGER NOT NULL,
    PRIMARY KEY (session_id, holder_id)
);
CREATE INDEX idx_lease_holders_session ON session_lease_holders(session_id, expires_at);
