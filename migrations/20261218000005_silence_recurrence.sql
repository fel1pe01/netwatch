-- Weekly recurring maintenance windows (JSON: {"days":["sat","sun"],"start":"02:00","duration_minutes":120}, UTC).
ALTER TABLE silences ADD COLUMN recurrence TEXT;
