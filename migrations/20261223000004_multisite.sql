-- Objective 9: multi-site monitoring.
-- Central (collector.enabled): the agents that registered, and the check results,
-- events and topology they forwarded. A result or event is identified by the agent
-- and the id the agent gave it, so a resent batch inserts nothing twice.
CREATE TABLE IF NOT EXISTS agents (
    agent_id TEXT PRIMARY KEY,
    site_id TEXT NOT NULL,
    version TEXT,
    config_hash TEXT,
    hostname TEXT,
    buffered INTEGER,
    first_seen_at TEXT NOT NULL,
    registered_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    last_result_at TEXT,
    results_received INTEGER NOT NULL DEFAULT 0,
    events_received INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS remote_check_results (
    agent_id TEXT NOT NULL,
    result_id TEXT NOT NULL,
    site_id TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    target TEXT NOT NULL,
    protocol TEXT NOT NULL,
    success BOOLEAN NOT NULL,
    latency_ms INTEGER,
    error TEXT,
    packet_loss_pct REAL,
    jitter_ms REAL,
    observed_at TEXT NOT NULL,
    received_at TEXT NOT NULL,
    PRIMARY KEY (agent_id, result_id)
);

CREATE INDEX IF NOT EXISTS idx_remote_check_results_observed
    ON remote_check_results (observed_at);
CREATE INDEX IF NOT EXISTS idx_remote_check_results_target
    ON remote_check_results (target, protocol, observed_at);

CREATE TABLE IF NOT EXISTS remote_events (
    agent_id TEXT NOT NULL,
    event_id TEXT NOT NULL,
    site_id TEXT NOT NULL,
    schema_version INTEGER NOT NULL,
    event_type TEXT NOT NULL,
    event_ts TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    state TEXT NOT NULL,
    source TEXT NOT NULL,
    dedup_key TEXT NOT NULL,
    evidence TEXT NOT NULL,
    metadata TEXT NOT NULL,
    received_at TEXT NOT NULL,
    PRIMARY KEY (agent_id, event_id)
);

CREATE INDEX IF NOT EXISTS idx_remote_events_ts ON remote_events (event_ts);

-- The last topology graph of each agent: {"nodes": [...], "edges": [...]}
CREATE TABLE IF NOT EXISTS agent_topology (
    agent_id TEXT PRIMARY KEY,
    site_id TEXT NOT NULL,
    graph TEXT NOT NULL,
    node_count INTEGER NOT NULL,
    edge_count INTEGER NOT NULL,
    received_at TEXT NOT NULL
);

-- Agent (upstream.enabled): results and events waiting to be sent to the central.
-- Written in the same transaction as check_results and events_v2; AUTOINCREMENT keeps
-- seq increasing even after the queue empties.
CREATE TABLE IF NOT EXISTS upstream_outbox (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL CHECK (kind IN ('result', 'event')),
    payload TEXT NOT NULL,
    created_at TEXT NOT NULL
);
