# Security policy

## Reporting a vulnerability

Please **do not open a public issue** for security problems. Use GitHub's private vulnerability
reporting (Security tab → "Report a vulnerability") on this repository. Include the version or
commit, a description, and steps to reproduce. You can expect an acknowledgement within a few days;
there is no formal SLA because this is a small project.

## Supported versions

Only the latest commit on `main` receives fixes. There are no long-term support branches.

## Security model (what the code enforces)

- **API authentication** is on by default (Bearer tokens, roles `administrator` / `operator` /
  `viewer`). With no tokens configured every `/api/v1/*` call returns `401`. `/health` and
  `/metrics` are public by default (`auth.public_paths`). Up to 2026-12-25 `/metrics` stayed open
  even when it was taken out of that list.
- **TLS on the API** (`tls.enabled`): HTTPS with rustls on `agent.listen`, TLS 1.2/1.3
  (`min_version`), ALPN h2/http1.1, optional mTLS (`require_client_auth` + `ca_file`). If the
  certificate or key cannot be loaded the server does not start; it never falls back to plain
  HTTP. TLS is off by default: keep the default bind `127.0.0.1:8080`, or enable TLS (or a
  reverse proxy that terminates it) before exposing the port.
- **Rate limiting** counts per client address (the TCP peer). `X-Forwarded-For` is honoured
  only from `rate_limit.trusted_proxies`, so a client cannot pick its own bucket.
- **SSRF protection**: every outbound HTTP/DNS/TCP/TLS/SNMP target is checked against `ssrf.*`
  (private, loopback and link-local ranges are blocked by default).
- **Secrets** (API tokens, Telegram token, SNMP communities and passwords) are referenced from
  environment variables with `${VAR}` and are never stored in SQLite, serialised to the API or
  written to logs. Incident reports redact secret-looking keys and values.
- **Untrusted input**: SNMP responses are bounded (interface cap, poll deadline, sanitised text),
  request bodies are validated and rate limiting is on by default.
- **Containers** run as a non-root user.

## Known limitations

- SNMPv1/v2c communities travel in clear text; SNMPv3 `no_auth_no_priv` and `auth_no_priv` offer
  no (or no payload) protection. Prefer `auth_priv` and an isolated management network. The same
  goes for the traps: only those of SNMPv3 (`snmp.traps.users`) authenticate the sender.
- `cargo audit` warns about one crate that nobody maintains any more (`chrono`), which has no known
  vulnerability. `.cargo/deny.toml` ignores that warning; no vulnerability is ignored.
- Telegram bot commands are limited to a whitelist and authenticated by allowed user ids; review
  `docs/TELEGRAM.md` before enabling them.

## Dependency hygiene

`cargo deny check` and `cargo audit` run in CI and in `./scripts/check.sh`, and so does the search for
secrets in every commit (`./scripts/check_secrets.sh`). Dependabot proposes the updates once a month
(`.github/dependabot.yml`).
