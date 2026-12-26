-- Hardware of the SNMP devices, from ENTITY-MIB (Objective 5): NULL when the device has no
-- entPhysicalTable or leaves the value empty.
ALTER TABLE snmp_devices ADD COLUMN model TEXT;
ALTER TABLE snmp_devices ADD COLUMN serial_number TEXT;
ALTER TABLE snmp_devices ADD COLUMN software_version TEXT;
