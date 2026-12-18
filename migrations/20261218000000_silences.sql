-- Maintenance silences (Objective 12). Rows are never deleted: cancelling sets
-- cancelled_at/cancelled_by so the history stays auditable.
CREATE TABLE IF NOT EXISTS silences (
    id TEXT PRIMARY KEY,
    entity_id TEXT,
    entity_type TEXT,
    reason TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    starts_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    cancelled_at TEXT,
    cancelled_by TEXT,
    CHECK (entity_id IS NOT NULL OR entity_type IS NOT NULL)
);

CREATE INDEX IF NOT EXISTS idx_silences_expires ON silences(expires_at);
