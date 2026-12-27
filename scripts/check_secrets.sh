#!/usr/bin/env bash
# Looks for credentials with gitleaks in every commit: a secret that was committed and then deleted
# is still there for whoever clones. What it says never has the secret, only where it is. What it
# finds and is not a secret goes to .gitleaks.toml, with the reason.
# Needs Docker (the image is pulled when missing). The container runs without network.
# Used by scripts/check.sh and by the security job of .github/workflows/ci.yml.
set -euo pipefail
cd "$(dirname "$0")/.."

if [ "$(git rev-parse --is-shallow-repository)" != false ]; then
  echo "This clone does not have every commit (git fetch --unshallow)" >&2
  exit 1
fi
status=0
report="$(docker run --rm --network none -v "$PWD:/repo:ro" -w /repo ghcr.io/gitleaks/gitleaks:v8.30.1 \
  git --no-banner --no-color --redact --verbose . 2>&1)" || status=$?
printf '%s\n' "$report"
[ "$status" -eq 0 ] || exit "$status"
# If git fails in there (a worktree, whose .git is somewhere else), it reads a part or nothing, and
# still says that it found no leaks
if grep -q ' ERR ' <<< "$report" || ! grep -Eq ' [1-9][0-9]* commits scanned' <<< "$report"; then
  echo "gitleaks could not read every commit" >&2
  exit 1
fi
