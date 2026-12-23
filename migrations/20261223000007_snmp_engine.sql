-- Identity of netwatch as an SNMPv3 receiver (Objective 5). The senders of informs derive their
-- keys from engine_id, so it never changes; engine_boots grows at every start (RFC 3414, 2.2).
CREATE TABLE IF NOT EXISTS snmp_engine (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    engine_id BLOB NOT NULL,
    engine_boots INTEGER NOT NULL
);
