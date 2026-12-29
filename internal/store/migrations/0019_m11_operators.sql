-- 0019_m11_operators.sql — M11 named operator accounts for RBAC and project scopes.
-- Only SHA-256 token hashes are stored; plaintext account tokens are returned
-- once at creation/rotation. Bootstrap --operator-token remains a built-in admin.
CREATE TABLE operators (
    operator_id  TEXT PRIMARY KEY,
    name         TEXT NOT NULL UNIQUE,
    role         TEXT NOT NULL DEFAULT 'operator',
    projects_json TEXT NOT NULL DEFAULT '[]',
    token_hash   TEXT NOT NULL UNIQUE,
    status       TEXT NOT NULL DEFAULT 'ACTIVE',
    created_by   TEXT NOT NULL DEFAULT '',
    created_at   INTEGER NOT NULL,
    updated_at   INTEGER NOT NULL
);
CREATE INDEX idx_operators_status ON operators(status);
