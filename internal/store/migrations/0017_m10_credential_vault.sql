-- 0017_m10_credential_vault.sql — M10 encrypted credential vault.
-- Secrets are sealed with the envelope vault DEK (or a token-derived fallback
-- key when envelope encryption is not configured) and never returned by list
-- endpoints, audit details or outbox payloads.
CREATE TABLE credential_vault (
    credential_id  TEXT PRIMARY KEY,
    name           TEXT NOT NULL,
    kind           TEXT NOT NULL,
    username       TEXT NOT NULL DEFAULT '',
    target         TEXT NOT NULL DEFAULT '',
    secret_cipher  BLOB NOT NULL,
    metadata_json  TEXT NOT NULL DEFAULT '{}',
    created_by     TEXT NOT NULL DEFAULT '',
    created_at     INTEGER NOT NULL,
    updated_at     INTEGER NOT NULL
);
CREATE INDEX idx_credential_vault_updated ON credential_vault(updated_at DESC);
