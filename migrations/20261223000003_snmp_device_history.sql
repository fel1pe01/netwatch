-- CPU and memory of SNMP devices over time (Objective 14): one point per
-- snmp.history_interval_seconds, kept snmp.history_retention_days.
CREATE TABLE IF NOT EXISTS snmp_device_history (
    target_id TEXT NOT NULL,
    observed_at TEXT NOT NULL,
    cpu_load_percent REAL,
    memory_used_bytes INTEGER,
    memory_total_bytes INTEGER,
    PRIMARY KEY (target_id, observed_at)
);
