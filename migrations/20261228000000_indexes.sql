-- Indexes for what is asked all the time, measured with a million results, 300000 events and
-- 100000 incidents. It takes a few seconds with that many rows. No row is touched.

-- Of two values and of six, SQLite chose these two instead of the one by time, and read and
-- sorted every result that passed to give the last fifty.
DROP INDEX IF EXISTS idx_check_results_protocol;
DROP INDEX IF EXISTS idx_check_results_success;

-- The same for the events of a type or of an entity. Each new index serves what the old one did.
CREATE INDEX IF NOT EXISTS idx_events_v2_type_time ON events_v2 (event_type, event_ts);
CREATE INDEX IF NOT EXISTS idx_events_v2_entity_time ON events_v2 (entity_id, event_ts);
DROP INDEX IF EXISTS idx_events_v2_event_type;
DROP INDEX IF EXISTS idx_events_v2_entity;

-- The last incidents: the table was read and sorted whole.
CREATE INDEX IF NOT EXISTS idx_incidents_created_at ON incidents (created_at);

-- In the order of their lists, results and events of the agents need no sorting.
CREATE INDEX IF NOT EXISTS idx_remote_check_results_newest
    ON remote_check_results (observed_at DESC, agent_id, result_id);
CREATE INDEX IF NOT EXISTS idx_remote_events_newest
    ON remote_events (event_ts DESC, agent_id, event_id);
DROP INDEX IF EXISTS idx_remote_check_results_observed;
DROP INDEX IF EXISTS idx_remote_events_ts;

-- No query uses these, and every write had to keep them.
DROP INDEX IF EXISTS idx_remote_check_results_target;
DROP INDEX IF EXISTS idx_events_v2_dedup_key;
DROP INDEX IF EXISTS idx_events_v2_correlation_id;
DROP INDEX IF EXISTS idx_snmp_traps_target;
DROP INDEX IF EXISTS idx_incidents_hypothesis;
