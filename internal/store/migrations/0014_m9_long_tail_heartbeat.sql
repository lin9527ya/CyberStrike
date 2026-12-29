-- 0014_m9_long_tail_heartbeat.sql — M9 third batch: bounded non-uniform
-- long-tail heartbeat override. Stored alongside the other hb_* override
-- columns; 0 means the legacy uniform jittered sleep.
ALTER TABLE sessions ADD COLUMN hb_long_tail_pct INTEGER NOT NULL DEFAULT 0;
