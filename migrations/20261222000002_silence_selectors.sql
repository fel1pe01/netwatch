-- Selective silences by subnet (CIDR, canonical form) and by tag (case-insensitive).
-- SQLite cannot change a CHECK constraint in place, so the table is rebuilt: a silence
-- now needs at least one of entity_id, entity_type, subnet or tag.
-- Recurrence JSON may also carry weeks_of_month, days_of_month and timezone (IANA);
-- rows without them keep their weekly UTC meaning.
CREATE TABLE silences_new (
    id TEXT PRIMARY KEY,
    entity_id TEXT,
    entity_type TEXT,
    subnet TEXT,
    tag TEXT,
    reason TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    starts_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    cancelled_at TEXT,
    cancelled_by TEXT,
    recurrence TEXT,
    CHECK (entity_id IS NOT NULL OR entity_type IS NOT NULL OR subnet IS NOT NULL OR tag IS NOT NULL)
);

INSERT INTO silences_new (id, entity_id, entity_type, reason, created_by, created_at,
                          starts_at, expires_at, cancelled_at, cancelled_by, recurrence)
SELECT id, entity_id, entity_type, reason, created_by, created_at,
       starts_at, expires_at, cancelled_at, cancelled_by, recurrence
FROM silences;

DROP TABLE silences;
ALTER TABLE silences_new RENAME TO silences;
CREATE INDEX IF NOT EXISTS idx_silences_expires ON silences(expires_at);
