#!/usr/bin/env bash
# Lints .github/workflows with actionlint, which also passes shellcheck to their scripts.
# Needs Docker (the image is pulled when missing). The container runs without network.
# Used by scripts/check.sh and by the docker job of .github/workflows/ci.yml.
set -euo pipefail
cd "$(dirname "$0")/.."

docker run --rm --network none -v "$PWD:/repo:ro" -w /repo rhysd/actionlint:1.7.12 -color
