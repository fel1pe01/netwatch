-- Windows keeps listing for days a neighbour that has left, without telling when it last saw it.
-- Deleted for the age of its last date, it would come back at once as one just seen. When the
-- system last listed it without a date; NULL when it gives one, as Linux and macOS do.
ALTER TABLE neighbors ADD COLUMN undated_at TEXT;
