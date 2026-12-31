-- P0/M12 payload store enhancement: per-(listener_id, name) lineage version,
-- parent payload id, build origin and artifact byte size. Existing rows keep
-- version 1 with an empty parent and origin 'record'.
ALTER TABLE payloads ADD COLUMN version INTEGER NOT NULL DEFAULT 1;
ALTER TABLE payloads ADD COLUMN parent_payload_id TEXT NOT NULL DEFAULT '';
ALTER TABLE payloads ADD COLUMN origin TEXT NOT NULL DEFAULT 'record';
ALTER TABLE payloads ADD COLUMN size_bytes INTEGER NOT NULL DEFAULT 0;
CREATE INDEX IF NOT EXISTS idx_payloads_lineage ON payloads(listener_id, name, created_at DESC);
