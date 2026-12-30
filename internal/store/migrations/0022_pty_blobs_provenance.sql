-- 0022_pty_blobs_provenance.sql — PTY glass-cabinet recording provenance.
-- Artifacts produced outside the task pipeline (Asciicast terminal recordings)
-- need explicit session/VRF attribution for project-scoped GetArtifact and
-- event filtering.
ALTER TABLE blobs ADD COLUMN source_session_id TEXT NOT NULL DEFAULT '';
ALTER TABLE blobs ADD COLUMN vrf_id TEXT NOT NULL DEFAULT '';
CREATE INDEX idx_blobs_source_session ON blobs(source_session_id);
