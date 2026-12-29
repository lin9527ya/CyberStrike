-- 0018_m11_projects.sql — M11 project workspace registry.
-- A project is a VRF-scoped engagement workspace. Explicit rows store display
-- metadata/color and an ARCHIVED status that blocks new listeners, enrollments,
-- envelopes and tasks in that VRF; unknown VRFs are surfaced implicitly.
CREATE TABLE projects (
    project_id  TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    color       TEXT NOT NULL DEFAULT '#4f8cff',
    status      TEXT NOT NULL DEFAULT 'ACTIVE',
    created_by  TEXT NOT NULL DEFAULT '',
    created_at  INTEGER NOT NULL,
    updated_at  INTEGER NOT NULL
);
CREATE INDEX idx_projects_status ON projects(status);
