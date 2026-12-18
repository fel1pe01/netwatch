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
  `/metrics` are public by default (`auth.public_paths`).
- **TLS on the API is not implemented**: the server refuses to start if `tls.enabled: true`.
  Put netwatch behind a reverse proxy that terminates TLS, and keep the default bind
  `127.0.0.1:8080` unless you have a firewall.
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
  no (or no payload) protection. Prefer `auth_priv` and an isolated management network.
- `cargo audit` reports allowed warnings; the only ignored advisory is documented in
  `.cargo/audit.toml` and `.cargo/deny.toml`.
- Telegram bot commands are limited to a whitelist and authenticated by allowed user ids; review
  `docs/TELEGRAM.md` before enabling them.

## Dependency hygiene

`cargo deny check` and `cargo audit` run in CI and in `./scripts/check.sh`.
