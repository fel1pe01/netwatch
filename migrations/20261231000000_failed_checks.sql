-- The checks that failed are few, and the page and the bot ask for them and for how many there are.
-- Without the index on `success`, which 20261228000000 dropped, that read every result. This one has
-- only their rows, and a query uses it if it says `success = 0`: not with a parameter.
CREATE INDEX IF NOT EXISTS idx_check_results_failed ON check_results (observed_at) WHERE success = 0;
