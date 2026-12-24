-- The id of a route was destination|interface, so of two default routes through the same
-- interface only the last one read was kept. It now has everything that identifies a route,
-- which makes the unique index redundant (and it left out the mask: 10.0.0.0/8 and 10.0.0.0/16
-- could not be together).
DROP INDEX IF EXISTS idx_routes_dest_iface_gw_metric;

-- That index did not see two equal routes without a gateway: the one seen last stays
DELETE FROM routes WHERE rowid IN (
    SELECT rowid FROM (
        SELECT rowid, ROW_NUMBER() OVER (
            PARTITION BY destination, mask, interface, gateway, metric
            ORDER BY last_seen DESC, rowid DESC) AS n
        FROM routes)
    WHERE n > 1);

UPDATE routes SET id = destination || '|' || COALESCE(mask, '') || '|' || interface || '|'
    || COALESCE(gateway, '') || '|' || COALESCE(metric, '');
