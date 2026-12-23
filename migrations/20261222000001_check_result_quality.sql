-- Packet loss and jitter of ICMP checks (synthetic check type `icmp`, a burst of
-- `count` echo requests). NULL for other protocols and for rows written before.
ALTER TABLE check_results ADD COLUMN packet_loss_pct REAL;
ALTER TABLE check_results ADD COLUMN jitter_ms REAL;
