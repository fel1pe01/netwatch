#!/usr/bin/env bash
# Validates the observability assets with the tools shipped in the images that
# compose.yaml pins:
#   - promtool check config  prometheus/prometheus.yml (and the rule files it loads)
#   - promtool test rules    prometheus/tests/netwatch_rules_test.yml (alert unit tests)
#   - amtool check-config    alertmanager/alertmanager.yml
# Needs Docker (images are pulled when missing). The containers run without network.
# Used by scripts/check.sh and by the docker job of .github/workflows/ci.yml.
set -euo pipefail
cd "$(dirname "$0")/.."

PROM_IMAGE=$(grep -m1 -o 'prom/prometheus:[^[:space:]"]*' compose.yaml)
AM_IMAGE=$(grep -m1 -o 'prom/alertmanager:[^[:space:]"]*' compose.yaml)

run() { docker run --rm --network none "$@"; }

echo "== promtool check config ($PROM_IMAGE)"
run --entrypoint promtool -v "$PWD/prometheus:/etc/prometheus:ro" "$PROM_IMAGE" \
  check config /etc/prometheus/prometheus.yml

echo "== promtool test rules"
run --entrypoint promtool -v "$PWD/prometheus:/etc/prometheus:ro" "$PROM_IMAGE" \
  test rules /etc/prometheus/tests/netwatch_rules_test.yml

echo "== amtool check-config ($AM_IMAGE)"
run --entrypoint amtool -v "$PWD/alertmanager:/etc/alertmanager:ro" "$AM_IMAGE" \
  check-config /etc/alertmanager/alertmanager.yml
