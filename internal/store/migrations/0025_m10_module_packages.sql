-- M10 signed module package registry. Artifact bytes live in the blob store
-- keyed by artifact_sha256; manifest_json plus artifact bytes are covered by
-- the Ed25519 signature. Empty vrf_id means a global (unscoped) package.
CREATE TABLE module_packages (
    package_id             TEXT PRIMARY KEY,
    name                   TEXT NOT NULL,
    version                TEXT NOT NULL,
    unit_kind              TEXT NOT NULL,
    entrypoint             TEXT NOT NULL DEFAULT 'go',
    abi_version            TEXT NOT NULL DEFAULT 'v1',
    artifact_sha256        TEXT NOT NULL,
    size_bytes             INTEGER NOT NULL,
    manifest_json          TEXT NOT NULL,
    signature              BLOB NOT NULL DEFAULT X'',
    signature_verified     INTEGER NOT NULL DEFAULT 0,
    capability_ids_json    TEXT NOT NULL DEFAULT '[]',
    os_json                TEXT NOT NULL DEFAULT '[]',
    arch_json              TEXT NOT NULL DEFAULT '[]',
    dependencies_json      TEXT NOT NULL DEFAULT '[]',
    extra_dll_imports_json TEXT NOT NULL DEFAULT '[]',
    ai_allowed             INTEGER NOT NULL DEFAULT 0,
    status                 TEXT NOT NULL DEFAULT 'ACTIVE',
    vrf_id                 TEXT NOT NULL DEFAULT '',
    created_by             TEXT NOT NULL DEFAULT '',
    created_at             INTEGER NOT NULL,
    updated_at             INTEGER NOT NULL
);
CREATE INDEX idx_module_packages_kind_status ON module_packages(unit_kind, status);
CREATE INDEX idx_module_packages_vrf ON module_packages(vrf_id);
CREATE UNIQUE INDEX idx_module_packages_name_version_vrf ON module_packages(vrf_id, name COLLATE NOCASE, version);
