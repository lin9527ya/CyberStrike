-- 0021_m11_rate_governance.sql — M11 session traffic policy and target rate lock windows.
-- blob_kbps/tasks_per_min are zero when unlimited; traffic_generation advances
-- on every set/clear so the gateway resends the latest policy once per transport.
ALTER TABLE sessions ADD COLUMN traffic_blob_kbps INTEGER NOT NULL DEFAULT 0;
ALTER TABLE sessions ADD COLUMN traffic_tasks_per_min INTEGER NOT NULL DEFAULT 0;
ALTER TABLE sessions ADD COLUMN traffic_generation INTEGER NOT NULL DEFAULT 0;
-- Sliding window length for target_rate_locks rows (existing rows default to 60s).
ALTER TABLE target_rate_locks ADD COLUMN window_seconds INTEGER NOT NULL DEFAULT 60;
