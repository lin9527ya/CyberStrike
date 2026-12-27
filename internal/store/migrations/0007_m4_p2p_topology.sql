-- 0007_m4_p2p_topology.sql — P2P parent/child session topology.
ALTER TABLE sessions ADD COLUMN parent_session_id TEXT NOT NULL DEFAULT '';
CREATE INDEX idx_sessions_parent_session ON sessions(parent_session_id);
