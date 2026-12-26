-- What operators decided about the probable causes of the incidents, each cause as it was then
-- (JSON). Causes are worked out from check results that are deleted when they get old: with
-- only the id, nobody could tell afterwards what had been decided. And an incident had room for
-- one decision, so rejecting a cause erased the one that had been confirmed.
-- The root_cause_* columns of `incidents` keep the decision that counts: the last cause that
-- was confirmed or, if there is none, the last one that was rejected.
CREATE TABLE IF NOT EXISTS incident_causes (
    incident_id TEXT NOT NULL,
    hypothesis_id TEXT NOT NULL,
    -- NULL in the decisions taken before this table: only the id was kept
    hypothesis TEXT,
    confirmed BOOLEAN NOT NULL,
    decided_by TEXT,
    decided_at TEXT,
    PRIMARY KEY (incident_id, hypothesis_id)
);

CREATE INDEX IF NOT EXISTS idx_incident_causes_hypothesis ON incident_causes(hypothesis_id);

INSERT INTO incident_causes (incident_id, hypothesis_id, confirmed, decided_by, decided_at)
SELECT id, root_cause_hypothesis_id, root_cause_confirmed, root_cause_confirmed_by,
       root_cause_confirmed_at
FROM incidents WHERE root_cause_hypothesis_id IS NOT NULL;

-- The timeline asks for the incidents that something happened to in a period.
CREATE INDEX IF NOT EXISTS idx_incidents_updated_at ON incidents(updated_at);
