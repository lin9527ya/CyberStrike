-- 0009_m4_session_reconcile.sql — persisted lifecycle timestamps and scan indexes
-- for time-driven session, task and lease reconciliation.
ALTER TABLE sessions ADD COLUMN offline_since INTEGER NOT NULL DEFAULT 0;
ALTER TABLE sessions ADD COLUMN lost_at INTEGER NOT NULL DEFAULT 0;
CREATE INDEX idx_sessions_state_last_seen ON sessions(state, last_seen_at);
CREATE INDEX idx_session_leases_expiry ON session_leases(lock_mode, expires_at);
