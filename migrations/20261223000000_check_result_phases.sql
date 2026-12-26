-- Measured phases of HTTP/HTTPS checks, in milliseconds (summed over redirects):
-- DNS resolution, TCP connect, TLS handshake and time to first byte. NULL when the
-- phase did not happen (IP literal, plain HTTP), for other protocols and for rows
-- written before.
ALTER TABLE check_results ADD COLUMN dns_ms REAL;
ALTER TABLE check_results ADD COLUMN connect_ms REAL;
ALTER TABLE check_results ADD COLUMN tls_ms REAL;
ALTER TABLE check_results ADD COLUMN ttfb_ms REAL;
