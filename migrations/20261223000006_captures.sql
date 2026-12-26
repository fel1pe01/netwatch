-- Packet captures asked for through the API (Objective 6): who asked for what and why. The
-- packets are in files, <id>.pcap in capture.directory, until expires_at; the row stays.
CREATE TABLE IF NOT EXISTS captures (
    id TEXT PRIMARY KEY,
    state TEXT NOT NULL,                   -- running, completed, failed or deleted
    interface TEXT NOT NULL,
    filter TEXT NOT NULL,                  -- as given to tcpdump; empty: every packet
    payload INTEGER NOT NULL,              -- 0: only the headers were kept
    duration_seconds INTEGER NOT NULL,     -- limits asked for
    max_bytes INTEGER NOT NULL,
    reason TEXT NOT NULL,
    requested_by TEXT NOT NULL,
    started_at TEXT NOT NULL,
    ended_at TEXT,
    stopped_by TEXT,                       -- duration, size, request or shutdown
    packets INTEGER NOT NULL DEFAULT 0,
    bytes INTEGER NOT NULL DEFAULT 0,
    error TEXT,
    expires_at TEXT,
    deleted_at TEXT,
    deleted_by TEXT                        -- a user, or 'retention'
);

CREATE INDEX IF NOT EXISTS idx_captures_started_at ON captures (started_at);
