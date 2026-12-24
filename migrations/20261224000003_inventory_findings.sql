-- Differences between the expected inventory (`inventory` in the configuration) and what there
-- is (Objective 11): only the ones that last. first_seen_at tells the lasting ones from the
-- passing ones, and announced_at the ones that have an incident to resolve. A row goes when its
-- difference ends, so the table needs no retention.
CREATE TABLE IF NOT EXISTS inventory_findings (
    entity_type TEXT NOT NULL,             -- device, interface, route or subnet
    name TEXT NOT NULL,                    -- as the inventory calls it
    field TEXT NOT NULL,                   -- '' when it is the entity that is missing or unexpected
    kind TEXT NOT NULL,                    -- missing, different or unexpected
    entity_id TEXT NOT NULL,               -- in the topology
    expected TEXT,
    actual TEXT,
    detail TEXT,
    first_seen_at TEXT NOT NULL,
    announced_at TEXT,
    PRIMARY KEY (entity_type, name, field)
);
