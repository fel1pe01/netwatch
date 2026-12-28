-- What is still to be told about the incidents. With no connection to Telegram it can wait for a
-- day, and the queue was only in memory: an outage that began with the network down was never told
-- if the computer started again before it was back.
CREATE TABLE IF NOT EXISTS pending_notices (
    -- The order in which they are told
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id TEXT NOT NULL,
    -- opened, worse, acknowledged, resolved or closed
    news TEXT NOT NULL,
    created_at TEXT NOT NULL
);
