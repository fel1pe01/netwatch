-- Neighbours at layer 2 (Objective 2): the ones the kernel of this host knows through ARP and
-- IPv6 neighbour discovery, kept scheduler.inventory_retention_days since they were last seen.
CREATE TABLE IF NOT EXISTS neighbors (
    id INTEGER PRIMARY KEY AUTOINCREMENT,  -- names the machine where its address cannot be shown
    interface TEXT NOT NULL,
    address TEXT NOT NULL,
    mac TEXT NOT NULL,
    previous_mac TEXT,                     -- the one before the last change
    mac_changed_at TEXT,
    router INTEGER NOT NULL DEFAULT 0,     -- announces itself as a router (IPv6)
    reachable INTEGER NOT NULL DEFAULT 0,  -- the kernel had just heard from it in the last look
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    UNIQUE (interface, address)
);

CREATE INDEX IF NOT EXISTS idx_neighbors_last_seen ON neighbors(last_seen);

-- The ones the SNMP devices know through LLDP (LLDP-MIB), replaced at every poll like
-- snmp_vlans. A chassis or a port is often identified by a MAC address.
CREATE TABLE IF NOT EXISTS snmp_lldp_neighbors (
    target_id TEXT NOT NULL,
    local_port_num INTEGER NOT NULL,       -- of LLDP; not an ifIndex
    remote_index INTEGER NOT NULL,
    local_if_index INTEGER,                -- NULL when the port matches no interface
    local_port TEXT NOT NULL,
    chassis_id TEXT NOT NULL,
    port_id TEXT NOT NULL,
    port_descr TEXT,
    sys_name TEXT,
    sys_descr TEXT,
    observed_at TEXT NOT NULL,
    PRIMARY KEY (target_id, local_port_num, remote_index)
);

-- How the device calls itself in LLDP: tells which neighbours are devices polled too
ALTER TABLE snmp_devices ADD COLUMN lldp_chassis_id TEXT;
