-- What the capacity job (capacity.warn_within_days) has to remember between two looks, also after
-- a restart: a growth is told when it has lasted two days, and a process that is restarted every
-- night would never see it last. One row at most for each interface, CPU or memory that is polled,
-- and only while there is something to remember.

CREATE TABLE IF NOT EXISTS capacity_watch (
    -- dedup_key of its alert
    resource TEXT PRIMARY KEY,
    -- 1: it is about to run out, and that has not been told yet. 0: it was told, and it is well
    growing INTEGER NOT NULL CHECK (growing IN (0, 1)),
    since TEXT NOT NULL
);
