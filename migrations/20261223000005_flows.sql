-- Traffic from NetFlow and IPFIX records (Objective 6): metadata only, never payload.
-- One row per conversation and 5-minute bucket, kept for flows.retention_days. Traffic beyond
-- flows.max_conversations per minute is added up in rows whose addresses are '*'.
CREATE TABLE IF NOT EXISTS flow_stats (
    bucket_at INTEGER NOT NULL,            -- start of the bucket, unix seconds
    exporter TEXT NOT NULL,
    src_addr TEXT NOT NULL,
    dst_addr TEXT NOT NULL,
    protocol INTEGER NOT NULL,
    port INTEGER NOT NULL,                 -- of the service; 0 without ports
    input_if INTEGER NOT NULL,
    output_if INTEGER NOT NULL,
    from_client INTEGER NOT NULL,          -- src_addr started the conversation
    bytes INTEGER NOT NULL,
    packets INTEGER NOT NULL,
    flows INTEGER NOT NULL,
    PRIMARY KEY (bucket_at, exporter, src_addr, dst_addr, protocol, port, input_if, output_if,
                 from_client)
) WITHOUT ROWID;

-- What the rules in flows.rules found. ended_at is NULL while it goes on; evidence is a JSON
-- array with some of the conversations.
CREATE TABLE IF NOT EXISTS flow_findings (
    id TEXT PRIMARY KEY,
    rule_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    source TEXT NOT NULL,
    target TEXT,
    severity TEXT NOT NULL,
    value REAL NOT NULL,
    threshold REAL NOT NULL,
    usual REAL,
    started_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    ended_at TEXT,
    evidence TEXT NOT NULL DEFAULT '[]'
);

CREATE INDEX IF NOT EXISTS idx_flow_findings_started_at ON flow_findings (started_at);
