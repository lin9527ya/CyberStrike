-- M10 arsenal / private 0-day contract registry.
-- Entries bind weapon metadata and capability contract ids to a deterministic
-- match_json fingerprint specification evaluated locally against the world
-- model and artifact blobs. Empty vrf_id means a global (unscoped) entry.
CREATE TABLE arsenal_entries (
    entry_id            TEXT PRIMARY KEY,
    name                TEXT NOT NULL,
    kind                TEXT NOT NULL,
    severity            TEXT NOT NULL DEFAULT 'medium',
    summary             TEXT NOT NULL DEFAULT '',
    vrf_id              TEXT NOT NULL DEFAULT '',
    match_json          TEXT NOT NULL DEFAULT '{}',
    capability_ids_json TEXT NOT NULL DEFAULT '[]',
    tags_json           TEXT NOT NULL DEFAULT '[]',
    status              TEXT NOT NULL DEFAULT 'ACTIVE',
    created_by          TEXT NOT NULL DEFAULT '',
    created_at          INTEGER NOT NULL,
    updated_at          INTEGER NOT NULL
);
CREATE INDEX idx_arsenal_entries_kind_status ON arsenal_entries(kind, status);
CREATE INDEX idx_arsenal_entries_vrf ON arsenal_entries(vrf_id);
CREATE UNIQUE INDEX idx_arsenal_entries_name_vrf ON arsenal_entries(vrf_id, name COLLATE NOCASE);
