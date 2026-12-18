-- Firing events held back by a maintenance silence (latest per dedup_key). Persisted so a
-- condition that outlives the silence still alerts after a restart.
CREATE TABLE IF NOT EXISTS deferred_alerts (
    dedup_key TEXT PRIMARY KEY,
    entity_id TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    event_json TEXT NOT NULL,
    deferred_at TEXT NOT NULL
);
