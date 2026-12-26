-- The incident engine asks, on every alert, for the last checks of an entity and of what depends
-- on it: it needs them by entity and time, without reading the rows to know whether they passed.
-- The index by (entity_id, entity_type) is dropped because this one serves its queries too.
CREATE INDEX IF NOT EXISTS idx_check_results_entity_time
    ON check_results(entity_id, observed_at, success);
DROP INDEX IF EXISTS idx_check_results_entity;

-- When an outage began or ended: a handful of rows among all the results.
CREATE INDEX IF NOT EXISTS idx_check_results_state_changes
    ON check_results(entity_id, observed_at) WHERE last_state_change = 1;
