-- 0013_m9_server_key_epoch.sql — M9 server static Noise key dual-slot rotation.
-- server_key_epoch records which Teamserver static key epoch a session last
-- completed a handshake with (1 for sessions created before this migration).
ALTER TABLE sessions ADD COLUMN server_key_epoch INTEGER NOT NULL DEFAULT 1;
CREATE INDEX idx_sessions_server_key_epoch ON sessions(server_key_epoch);
