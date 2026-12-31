#!/usr/bin/env bash
# Validates the observability assets with the tools shipped in the images that
# compose.yaml pins:
#   - promtool check config  prometheus/prometheus.yml (and the rule files it loads)
#   - promtool test rules    prometheus/tests/netwatch_rules_test.yml (alert unit tests)
#   - amtool check-config    alertmanager/alertmanager.yml, as it is and as alertmanager/start.sh
#                            leaves it with a token and the credentials of a bot (these are not real)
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

echo "== amtool check-config, with Telegram and a token of netwatch"
# In place of Alertmanager, amtool looks at the configuration it would start with. What it says comes
# out where start.sh leaves the log of Alertmanager, that is, by the standard error
# shellcheck disable=SC2016
said=$(run --entrypoint /bin/sh -v "$PWD/alertmanager:/etc/alertmanager:ro" --tmpfs /tmp --tmpfs /stub:mode=1777,exec \
  -e TELEGRAM_BOT_TOKEN=1:not-a-real-token -e TELEGRAM_CHAT_ID=-1001 \
  -e NETWATCH_ALERTMANAGER_TOKEN=nw_not-a-real-token "$AM_IMAGE" -c '
    printf "%s\n" "#!/bin/sh" "exec amtool check-config \"\${1#--config.file=}\"" >/stub/alertmanager
    chmod +x /stub/alertmanager
    PATH=/stub:$PATH exec sh /etc/alertmanager/start.sh' 2>&1) || { printf '%s\n' "$said"; exit 1; }
printf '%s\n' "$said"
grep -q "5 receivers" <<<"$said"
# With both: the last copy is the one of Telegram, and nothing was wrong with the token
grep -q "Checking .*/telegram.yml" <<<"$said"
if grep -q "NETWATCH_ALERTMANAGER_TOKEN" <<<"$said"; then exit 1; fi
