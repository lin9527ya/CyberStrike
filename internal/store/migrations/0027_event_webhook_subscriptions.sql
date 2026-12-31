-- P1/M13 automation: outbox event webhook subscriptions with bounded retries,
-- dead-letter retention and payload snapshots for deterministic redelivery.
CREATE TABLE webhook_subscriptions (
    subscription_id     TEXT PRIMARY KEY,
    name                TEXT NOT NULL,
    url                 TEXT NOT NULL,
    event_patterns_json TEXT NOT NULL,
    secret              TEXT NOT NULL,
    status              TEXT NOT NULL DEFAULT 'ACTIVE',
    created_seq         INTEGER NOT NULL DEFAULT 0,
    created_at          INTEGER NOT NULL,
    updated_at          INTEGER NOT NULL
);

CREATE TABLE webhook_deliveries (
    delivery_id      TEXT PRIMARY KEY,
    subscription_id  TEXT NOT NULL,
    event_seq        INTEGER NOT NULL,
    topic            TEXT NOT NULL,
    state            TEXT NOT NULL,
    attempts         INTEGER NOT NULL DEFAULT 0,
    next_attempt_at  INTEGER NOT NULL,
    last_status_code INTEGER NOT NULL DEFAULT 0,
    last_error       TEXT NOT NULL DEFAULT '',
    payload_json     BLOB NOT NULL,
    created_at       INTEGER NOT NULL,
    updated_at       INTEGER NOT NULL,
    delivered_at     INTEGER NOT NULL DEFAULT 0,
    UNIQUE(subscription_id, event_seq)
);

CREATE INDEX idx_webhook_deliveries_due ON webhook_deliveries(state, next_attempt_at);
CREATE INDEX idx_webhook_deliveries_sub ON webhook_deliveries(subscription_id, created_at DESC);
CREATE INDEX idx_webhook_deliveries_created ON webhook_deliveries(created_at DESC);

-- Single-row durable scan cursor so a restart resumes from the last scanned
-- outbox sequence without replaying or dropping events.
CREATE TABLE IF NOT EXISTS webhook_worker_state (
  singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
  cursor INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
