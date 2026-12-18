-- Latest SNMP poll results per configured target (Objective 5). No credentials are stored.
CREATE TABLE IF NOT EXISTS snmp_devices (
    target_id TEXT PRIMARY KEY,
    address TEXT NOT NULL,
    sys_name TEXT,
    sys_descr TEXT,
    sys_object_id TEXT,
    sys_location TEXT,
    sys_contact TEXT,
    sys_up_time_ticks INTEGER,
    interface_count INTEGER NOT NULL DEFAULT 0,
    interfaces_truncated INTEGER NOT NULL DEFAULT 0,
    last_polled_at TEXT NOT NULL,
    last_success_at TEXT,
    last_error TEXT
);

CREATE TABLE IF NOT EXISTS snmp_interfaces (
    target_id TEXT NOT NULL,
    if_index INTEGER NOT NULL,
    if_name TEXT NOT NULL,
    if_descr TEXT NOT NULL,
    if_type INTEGER NOT NULL,
    if_mtu INTEGER NOT NULL,
    speed_bps INTEGER NOT NULL,
    admin_status INTEGER NOT NULL,
    oper_status INTEGER NOT NULL,
    in_octets INTEGER NOT NULL,
    out_octets INTEGER NOT NULL,
    counter_bits INTEGER NOT NULL,
    in_errors INTEGER NOT NULL,
    out_errors INTEGER NOT NULL,
    in_discards INTEGER NOT NULL,
    out_discards INTEGER NOT NULL,
    in_bps REAL,
    out_bps REAL,
    observed_at TEXT NOT NULL,
    PRIMARY KEY (target_id, if_index)
);
