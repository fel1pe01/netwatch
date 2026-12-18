-- Vendor derived from the enterprise number in sysObjectID, and interface traffic history.
ALTER TABLE snmp_devices ADD COLUMN vendor TEXT;

CREATE TABLE IF NOT EXISTS snmp_interface_history (
    target_id TEXT NOT NULL,
    if_index INTEGER NOT NULL,
    observed_at TEXT NOT NULL,
    in_bps REAL NOT NULL,
    out_bps REAL NOT NULL,
    in_octets INTEGER NOT NULL,
    out_octets INTEGER NOT NULL,
    in_errors INTEGER NOT NULL,
    out_errors INTEGER NOT NULL,
    PRIMARY KEY (target_id, if_index, observed_at)
);

CREATE INDEX IF NOT EXISTS idx_snmp_history_observed ON snmp_interface_history(observed_at);
