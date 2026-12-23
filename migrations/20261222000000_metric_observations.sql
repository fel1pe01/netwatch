-- Unified metric time series read by the alert engine, the anomaly detector, the
-- capacity planner and root cause analysis.
--
-- Scheduled checks are persisted in check_results (single writer); nothing in the
-- server wrote the legacy observations table, so those consumers saw no data
-- outside tests. This view exposes both with the observations shape:
--   metric     "<protocol>_latency_ms"
--   value      latency in ms; 0 means the check failed. A successful check faster
--              than the 1 ms resolution (or without a latency) counts as 1 ms so
--              that 0 keeps meaning "failed".
--   confidence 'low' for failed checks (root cause analysis selects them by it)
CREATE VIEW IF NOT EXISTS metric_observations AS
SELECT id, device_id, metric, value, source, confidence, observed_at, created_at, updated_at
FROM observations
UNION ALL
SELECT id,
       entity_id AS device_id,
       protocol || '_latency_ms' AS metric,
       CAST(CASE WHEN success THEN MAX(COALESCE(latency_ms, 1), 1) ELSE 0 END AS REAL) AS value,
       'check_results' AS source,
       CASE WHEN success THEN 'high' ELSE 'low' END AS confidence,
       observed_at,
       observed_at AS created_at,
       observed_at AS updated_at
FROM check_results;
