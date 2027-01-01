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
- Migrations are append-only: never edit one that has been applied; add a new file, and its hash to
  `tests/fixtures/migrations.sha384` (a test tells you how).
- Public API or config changes need tests and updates to `docs/API.md`, `docs/CONFIGURATION.md`,
  `config.example.yaml` and the README status.
- Documentation must match reality: mark things "done" only when they are connected, tested and verified.
  Say so explicitly when something could not be verified (for example Docker or Grafana).
- Never commit secrets, `.env`, or SQLite files (`netwatch.sqlite*` is ignored).

## Tests

Each test uses its own `tempfile::tempdir()` database. SNMP behaviour is tested against an in-process
`async-snmp` agent (no external simulator). A test waits for what it checks, with room to spare: one that
fails now and then is a bug to fix. `docs/TESTING.md` says how to reproduce the slow disk of the CI.

## Dependencies

The licences of the crates go inside the program, and `netwatch licenses` shows them. When one arrives, leaves or
changes its licence, `tests/third_party_notices_test.py` fails until this is committed with the change:

```bash
python3 scripts/third_party_notices.py        # it writes THIRD-PARTY-NOTICES.txt from what each crate brings
```

It can happen in the monthly pull request of Dependabot. Then do that in its branch: `git fetch`, `git switch` to
it, the script, commit and push.

## Releases

`.github/workflows/release.yml` makes them from a tag. Whoever can push a tag `v*` can sign as this
workflow, also with a changed copy of it. Here only an administrator can, since 2026-12-27. A fork needs the
same rule before its first release: on GitHub, Settings → Rules → Rulesets → New ruleset → New tag ruleset,
"Active", for `v*`, with "Restrict creations", "Restrict updates" and "Restrict deletions". Its bypass list
must have the role "Repository admin", with "Always allow": if it is empty, nobody can make a tag.

1. Change `version` in `Cargo.toml` and `Cargo.lock` (`cargo check` updates the second), and merge it
   to `main`. What those who upgrade have to know goes in
   [OPERATIONS.md](docs/OPERATIONS.md#upgrading), under the name of the version: the text of the release sends
   them there, and the rest of it is only the titles of the pull requests.
2. Try it without publishing: push a branch `rehearsal/<whatever>`, or Actions → Release → Run
   workflow. It passes every check of the CI and the stack of Compose, and builds the image for amd64
   and arm64, and the binaries of Linux, Windows and macOS. With them it makes the GitHub release as a
   draft, which only who can write to the repository sees, and deletes it. Only here the binary for Apple
   silicon runs on one of those Macs: do not go on until that has passed too, with the commit of the release.
3. `git tag vX.Y.Z && git push origin vX.Y.Z`, on the commit of `main`. The pipeline stops if the tag is
   not the version of `Cargo.toml` (`scripts/release_version.sh`), and `latest` only moves if no tag is
   newer.
4. Only the first time: look whether anybody can pull the image, without signing in. If not, in its page on
   GitHub (Packages), Package settings → Change visibility → Public. That cannot be undone.

GitHub is often short of those Macs, and then it cancels that job of the rehearsal
([why](docs/TESTING.md#continuous-integration)): "Re-run failed jobs", in the page of the run, asks for another. A
release needs none of them, but it does need Intel ones, and now and then there is none either: it happened to 0.1.0.
The same button goes on from there: nothing is published before every binary is built. It also repeats a test that fails
now and then, as it did with 0.2.0; correct the test too.

What only a tag runs is the login and the push to GHCR, the signature, and making the GitHub release public. It ran for
the first time with 0.1.0, on 2026-12-27. If one of them fails, fix it and release the next version: the tag of a
release does not move.

The jobs that can publish, and the one whose binaries they sign, name each action by its commit, with
the version in a comment, and each image that builds by its digest (`release.yml` and the `builder` of the
`Dockerfile`). Dependabot proposes the new actions once a month (`.github/dependabot.yml`): look at what changed
in them before you merge it. Nothing proposes the images: look at them before a release. To change one by hand,
change both parts:

```bash
git ls-remote --tags https://github.com/<owner>/<action>   # the commit; with ^{}, if there are two lines
docker buildx imagetools inspect <image>:<version>         # the digest
```

## Commits and PRs

One logical change per commit, imperative subject, explain the why in the body.

## Licence

Netwatch has two, and whoever uses it chooses: [MIT](LICENSE-MIT) or [Apache 2.0](LICENSE-APACHE). Those of the
crates that it contains are in [THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt).

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in the work by you,
as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.
