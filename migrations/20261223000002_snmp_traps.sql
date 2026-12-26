-- SNMP traps and informs accepted by the notification receiver (Objective 5). Bounded by
-- snmp.traps.retention_days and a row cap; varbinds is a JSON array of {oid, value}.
CREATE TABLE IF NOT EXISTS snmp_traps (
    id TEXT PRIMARY KEY,
    received_at TEXT NOT NULL,
    source TEXT NOT NULL,
    target_id TEXT,
    version TEXT NOT NULL,
    kind TEXT NOT NULL,
    trap_oid TEXT NOT NULL,
    trap_name TEXT,
    if_index INTEGER,
    uptime_ticks INTEGER NOT NULL,
    varbinds TEXT NOT NULL DEFAULT '[]',
    varbinds_truncated INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_snmp_traps_received_at ON snmp_traps (received_at);
CREATE INDEX IF NOT EXISTS idx_snmp_traps_target ON snmp_traps (target_id, received_at);
