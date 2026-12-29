-- 0015_listener_oob_handoff.sql — M9 OOB auto handoff per-listener policy.
-- When set, blob results for sessions on this listener are offered an OOB
-- upload path regardless of the global --oob-handoff-bytes threshold.
ALTER TABLE listeners ADD COLUMN oob_handoff INTEGER NOT NULL DEFAULT 0;
