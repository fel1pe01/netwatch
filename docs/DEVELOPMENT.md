# Development Guide

## Project structure

[PROJECT_STRUCTURE.md](PROJECT_STRUCTURE.md) says where each thing is, and [ARCHITECTURE.md](ARCHITECTURE.md)
how the parts work together.

## Running the tests

```bash
cargo test --locked --all-targets --all-features --no-fail-fast
```

The other suites (web UI, scripts, E2E, stack) and how to measure the totals: [TESTING.md](TESTING.md).

## Building for release

```bash
cargo build --release
```

The binary will be available at `target/release/netwatch`.

## Code Quality Checks

```bash
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
```

## Claude Code

The reviewers, skills and plugins that Claude Code loads in this repository are in `.claude/`. What each one
does, what it costs and how to set it up on another machine: [.claude/README.md](../.claude/README.md). What was
considered, what was left out, and how to split work among subagents: [CLAUDE_CODE_TOOLING.md](CLAUDE_CODE_TOOLING.md).
Both are in Spanish.

## Security Validation

```bash
cargo audit
cargo deny check advisories bans licenses sources
```

`.cargo/audit.toml` ignores nothing. `.cargo/deny.toml` ignores one crate without maintenance (`chrono`), with a
comment; `cargo audit` warns about it without failing.

## E2E Smoke Test

```bash
./scripts/e2e_smoke.sh
```

Checks the CLI, the HTTP API, the metrics and the topology against the release binary. It needs port 8080 free.

## Pre-push Validation (Local CI Replica)

The repository includes `scripts/check.sh`, a comprehensive validation script that mirrors the CI pipeline. Run it before pushing:

```bash
./scripts/check.sh
```

### Docker Validation Behavior

The Docker step in `check.sh` automatically manages the `netwatch:check` validation image:

- **Image exists**: Deletes it first, then rebuilds from scratch with `docker build --pull -t netwatch:check .`
- **Image absent**: Builds directly
- **Build failure**: Recorded as FAIL in the summary with the build log shown
- **Cleanup**: The validation image is removed after the check (best-effort)

This ensures the Docker build is always tested from a clean state, matching CI behavior.

### Docker Desktop on WSL2

For the Docker validation to work in WSL2:

1. Install **Docker Desktop for Windows**
2. Enable **WSL 2 integration** in Docker Desktop Settings → Resources → WSL Integration
3. Ensure your Ubuntu distro is toggled on
4. The `docker` CLI in WSL will then connect to the Docker Desktop daemon

If Docker is unavailable or you want to skip the Docker build:

```bash
./scripts/check.sh --skip-docker
```

This skips everything that takes Docker: the image, `check_observability.sh` (`promtool` and `amtool`),
`check_workflows.sh` (`actionlint`) and `check_secrets.sh` (`gitleaks`). The summary names the four, and the
validation does not count as incomplete (exit code 0), but the CI does run them.

### Validation Modes

| Mode | Command | Exit Code | Use Case |
|------|---------|-----------|----------|
| Full (pre-push) | `./scripts/check.sh` | 0=pass, 1=fail, 3=incomplete | Default; runs everything from clean |
| Quick iteration | `./scripts/check.sh --quick` | 3 (incomplete) | fmt, check, test, clippy only |
| Skip Docker | `./scripts/check.sh --skip-docker` | 0/1/3 | No Docker / WSL without Docker Desktop |
| Skip security | `./scripts/check.sh --skip-audit` | 0/1/3 | No cargo-audit/deny installed |
| Skip E2E | `./scripts/check.sh --skip-e2e` | 0/1/3 | No release binary / slow environment |

See `./scripts/check.sh --help` for all options.

## Configuration

```bash
cp config.example.yaml config.yaml
```

`config.example.yaml` has every option with a comment, and [CONFIGURATION.md](CONFIGURATION.md) explains them.

Run with config:
```bash
./target/release/netwatch --config config.yaml
```

Or use environment variables:
```bash
NETWATCH_STORAGE_PATH=/data/netwatch.sqlite NETWATCH_LOG_LEVEL=debug ./target/release/netwatch
```
