-- 802.1Q VLANs reported by SNMP devices (Q-BRIDGE-MIB) and the port VLAN id of each
-- interface (Objective 5). Member ports are JSON arrays of ifIndex.
CREATE TABLE IF NOT EXISTS snmp_vlans (
    target_id TEXT NOT NULL,
    vlan_id INTEGER NOT NULL,
    name TEXT NOT NULL,
    egress_if_indexes TEXT NOT NULL DEFAULT '[]',
    untagged_if_indexes TEXT NOT NULL DEFAULT '[]',
    observed_at TEXT NOT NULL,
    PRIMARY KEY (target_id, vlan_id)
);

ALTER TABLE snmp_interfaces ADD COLUMN pvid INTEGER;
