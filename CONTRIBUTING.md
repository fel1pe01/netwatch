# Contributing

Thanks for helping. The short version: small, tested, documented changes.

## Setup

```bash
git clone git@github.com:fel1pe01/netwatch.git && cd netwatch
cp .env.example .env && cp config.example.yaml config.yaml
cargo build --locked --release
```

Run the binary from the repository root: `storage.path` in `config.example.yaml` is relative to the
working directory. Migrations are embedded in the binary. All commands are in
[docs/COMMANDS.md](docs/COMMANDS.md).

## Before you push

```bash
./scripts/check.sh            # fmt, check, tests, doc tests, clippy, release build, audit, deny, E2E, Docker
./scripts/check.sh --quick    # fmt, check, tests, clippy while iterating
```

A change is not done until `cargo fmt --check`, `cargo clippy --all-targets --all-features -- -D warnings`,
`cargo test --locked --all-targets --all-features` and `cargo build --locked --release` pass.

## Rules

- No `unwrap()` / `expect()` outside tests (static `Lazy` metric registration is the existing exception);
  use `thiserror` in the library and `anyhow` in the binary.
- Log with `tracing`; `println!` only for CLI command output.
- Metric labels must have bounded cardinality: no IPs, hosts, targets or ids as labels.
  `tests/observability_assets_tests.rs` also checks that dashboards and alert rules only use exported metrics.
- Outbound network access goes through `SsrfPolicy`. All network, SNMP and config input is untrusted:
  validate it, bound sizes and set timeouts.
- Migrations are append-only: never edit one that has been applied; add a new file.
- Public API or config changes need tests and updates to `docs/API.md`, `docs/CONFIGURATION.md`,
  `config.example.yaml` and the README status.
- Documentation must match reality: mark things "done" only when they are connected, tested and verified.
  Say so explicitly when something could not be verified (for example Docker or Grafana).
- Never commit secrets, `.env`, or SQLite files (`netwatch.sqlite*` is ignored).

## Tests

Each test uses its own `tempfile::tempdir()` database. SNMP behaviour is tested against an in-process
`async-snmp` agent (no external simulator). Tests that rely on fixed sleeps can be flaky on a heavily
loaded machine; re-run the single test before assuming a regression.

## Commits and PRs

One logical change per commit, imperative subject, explain the why in the body.
