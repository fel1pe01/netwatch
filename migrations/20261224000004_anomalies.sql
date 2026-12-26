-- Anomalies found (Objective 7), from when they start until they end. They used to be only in
-- the memory of the detector: a restart forgot them, nothing said that they were over and
-- operators could not tell the false ones apart. retention_prune deletes the ones that ended
-- scheduler.events_retention_days ago.
CREATE TABLE IF NOT EXISTS anomalies (
    id TEXT PRIMARY KEY,
    entity_id TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    protocol TEXT NOT NULL,
    kind TEXT NOT NULL,                -- spike, drift or pattern_break
    severity TEXT NOT NULL,
    value REAL NOT NULL,               -- this and the next ones, of its worst moment
    baseline_mean REAL NOT NULL,
    baseline_stddev REAL NOT NULL,
    score REAL NOT NULL,
    change REAL NOT NULL,              -- ms above or below the usual, 0 if that is not unusual
    spread_change REAL NOT NULL,       -- the same, of the standard deviation
    description TEXT NOT NULL,
    evidence TEXT NOT NULL,            -- JSON, of the event that announced it
    started_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    usual_since TEXT,                  -- it has looked usual since then; NULL if it does not
    ended_at TEXT,                     -- NULL while it lasts
    delivered INTEGER NOT NULL DEFAULT 0, -- 1: the incident engine has its event
    false_positive INTEGER,            -- what an operator said: 1 false, 0 real, NULL nothing
    feedback_by TEXT,
    feedback_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_anomalies_entity ON anomalies(entity_id, protocol, kind, started_at);
CREATE INDEX IF NOT EXISTS idx_anomalies_started_at ON anomalies(started_at);
CREATE INDEX IF NOT EXISTS idx_anomalies_ended_at ON anomalies(ended_at);
