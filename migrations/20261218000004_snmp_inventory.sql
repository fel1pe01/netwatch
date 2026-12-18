-- Host resources (HOST-RESOURCES-MIB) and inventory metadata for SNMP devices.
ALTER TABLE snmp_devices ADD COLUMN cpu_load_percent REAL;
ALTER TABLE snmp_devices ADD COLUMN memory_total_bytes INTEGER;
ALTER TABLE snmp_devices ADD COLUMN memory_used_bytes INTEGER;
ALTER TABLE snmp_devices ADD COLUMN site TEXT;
ALTER TABLE snmp_devices ADD COLUMN device_type TEXT;
ALTER TABLE snmp_devices ADD COLUMN tags TEXT NOT NULL DEFAULT '[]';
