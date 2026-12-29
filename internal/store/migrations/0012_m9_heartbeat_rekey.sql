-- 0012_m9_heartbeat_rekey.sql — M9 first batch: per-session heartbeat override
-- with a work window, and the persisted transport key epoch used by the
-- rekey handshake ratchet.
--
-- sessions.sleep_sec / jitter_pct keep storing the value reported by the
-- implant. An override is active when hb_generation > 0 AND hb_sleep_sec > 0;
-- clearing an override advances hb_generation and sets hb_sleep_sec = 0 so
-- the gateway can tell the implant to revert to its build-time config.
ALTER TABLE sessions ADD COLUMN hb_sleep_sec INTEGER NOT NULL DEFAULT 0;
ALTER TABLE sessions ADD COLUMN hb_jitter_pct INTEGER NOT NULL DEFAULT 0;
ALTER TABLE sessions ADD COLUMN hb_work_window TEXT NOT NULL DEFAULT '';
ALTER TABLE sessions ADD COLUMN hb_generation INTEGER NOT NULL DEFAULT 0;
ALTER TABLE sessions ADD COLUMN key_epoch INTEGER NOT NULL DEFAULT 1;
