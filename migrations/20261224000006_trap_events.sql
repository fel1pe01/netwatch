-- Viewers read the events and must not see MAC addresses, and any variable of an SNMP
-- notification can have one, in its value or in its index. The event no longer has them: this
-- takes them from the events stored or queued before. Operators have them in snmp_traps, for as
-- long as the notification is kept there.
UPDATE events_v2 SET evidence = json_remove(evidence, '$.raw.varbinds')
WHERE event_type = 'snmp_trap' AND json_valid(evidence);

UPDATE remote_events SET evidence = json_remove(evidence, '$.raw.varbinds')
WHERE event_type = 'snmp_trap' AND json_valid(evidence);

UPDATE upstream_outbox SET payload = json_remove(payload, '$.evidence.raw.varbinds')
WHERE kind = 'event'
  AND CASE WHEN json_valid(payload) THEN json_extract(payload, '$.event_type') END = 'snmp_trap';
