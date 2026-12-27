-- 0006_m5_factory_analyzer.sql — M5 offline parser idempotency ledger.

CREATE TABLE offline_parse_results (
    artifact_id       TEXT NOT NULL,
    parser_version    TEXT NOT NULL,
    parser_id         TEXT NOT NULL DEFAULT '',
    sha256            TEXT NOT NULL DEFAULT '',
    graph_diff_json   TEXT NOT NULL,
    facts_count       INTEGER NOT NULL DEFAULT 0,
    entities_count    INTEGER NOT NULL DEFAULT 0,
    edges_count       INTEGER NOT NULL DEFAULT 0,
    applied_at        INTEGER NOT NULL,
    PRIMARY KEY (artifact_id, parser_version)
);
CREATE INDEX idx_offline_parse_artifact ON offline_parse_results(artifact_id, applied_at);
