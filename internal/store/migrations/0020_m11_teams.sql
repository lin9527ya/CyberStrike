-- 0020_m11_teams.sql — M11 teams, memberships, one-time invites and project ownership.
-- Only SHA-256 invite token hashes are stored; plaintext invite tokens are
-- returned once at creation. Projects may belong to at most one team and team
-- members inherit access to the project's VRF in addition to direct scopes.
CREATE TABLE teams (
    team_id     TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    status      TEXT NOT NULL DEFAULT 'ACTIVE',
    created_by  TEXT NOT NULL DEFAULT '',
    created_at  INTEGER NOT NULL,
    updated_at  INTEGER NOT NULL
);
CREATE TABLE team_members (
    team_id     TEXT NOT NULL,
    operator_id TEXT NOT NULL,
    team_role   TEXT NOT NULL DEFAULT 'member',
    added_by    TEXT NOT NULL DEFAULT '',
    added_at    INTEGER NOT NULL,
    PRIMARY KEY (team_id, operator_id)
);
CREATE INDEX idx_team_members_operator ON team_members(operator_id);
CREATE TABLE team_invites (
    invite_id   TEXT PRIMARY KEY,
    team_id     TEXT NOT NULL,
    operator_id TEXT NOT NULL,
    team_role   TEXT NOT NULL DEFAULT 'member',
    token_hash  TEXT NOT NULL UNIQUE,
    expires_at  INTEGER NOT NULL,
    created_by  TEXT NOT NULL DEFAULT '',
    created_at  INTEGER NOT NULL,
    accepted_at INTEGER NOT NULL DEFAULT 0,
    revoked_at  INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX idx_team_invites_team ON team_invites(team_id);
ALTER TABLE projects ADD COLUMN team_id TEXT NOT NULL DEFAULT '';
CREATE INDEX idx_projects_team ON projects(team_id);
