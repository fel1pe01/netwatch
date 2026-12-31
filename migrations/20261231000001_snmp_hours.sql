-- The capacity trends look at the average of each hour, and took it from the samples, which are kept
-- for two weeks by default. A month of them shows slower growths, but all its samples are too much.
-- Now each sample is also added to its hour, and the hours are kept for as long as the trends look back.
CREATE TABLE IF NOT EXISTS snmp_interface_hours (
    target_id TEXT NOT NULL,
    if_index INTEGER NOT NULL,
    -- Since 1970
    hour INTEGER NOT NULL,
    -- The busier direction of each sample, all of them added
    busier_bps REAL NOT NULL,
    samples INTEGER NOT NULL,
    PRIMARY KEY (target_id, if_index, hour)
) WITHOUT ROWID;

-- The same of the devices, some of which only tell one of the two
CREATE TABLE IF NOT EXISTS snmp_device_hours (
    target_id TEXT NOT NULL,
    hour INTEGER NOT NULL,
    cpu_percent REAL NOT NULL,
    cpu_samples INTEGER NOT NULL,
    memory_percent REAL NOT NULL,
    memory_samples INTEGER NOT NULL,
    PRIMARY KEY (target_id, hour)
) WITHOUT ROWID;

-- The samples that there are already. They are added one by one, as a poll does: a GROUP BY sorts
-- them first, in a temporary file that does not fit everywhere.
INSERT INTO snmp_interface_hours
SELECT target_id, if_index, hour, busier_bps, 1
FROM (SELECT target_id, if_index, CAST(strftime('%s', observed_at) AS INTEGER) / 3600 AS hour,
             MAX(in_bps, out_bps) AS busier_bps
      FROM snmp_interface_history)
WHERE hour IS NOT NULL
ON CONFLICT DO UPDATE SET busier_bps = busier_bps + excluded.busier_bps,
    samples = samples + excluded.samples;

INSERT INTO snmp_device_hours
SELECT target_id, hour, COALESCE(cpu, 0), cpu IS NOT NULL, COALESCE(memory, 0), memory IS NOT NULL
FROM (SELECT target_id, CAST(strftime('%s', observed_at) AS INTEGER) / 3600 AS hour,
             cpu_load_percent AS cpu, 100.0 * memory_used_bytes / memory_total_bytes AS memory
      FROM snmp_device_history)
WHERE hour IS NOT NULL
ON CONFLICT DO UPDATE SET cpu_percent = cpu_percent + excluded.cpu_percent,
    cpu_samples = cpu_samples + excluded.cpu_samples,
    memory_percent = memory_percent + excluded.memory_percent,
    memory_samples = memory_samples + excluded.memory_samples;
