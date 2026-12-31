#!/usr/bin/env bash
# Smoke test of the Docker Compose stack (Objective 4) on an isolated copy:
# its own project name, network, container names, ports, volumes and image tag,
# so a stack already running from this directory is never touched.
#
#   ./scripts/compose_smoke.sh            # builds netwatch-smoke:local first
#   ./scripts/compose_smoke.sh --no-build # reuses netwatch-smoke:local
#
# Checks: every service of --profile full running and netwatch healthy;
# Prometheus scrapes netwatch and loads the rules; Grafana provisions the
# dashboards and queries Prometheus; an alert posted to Alertmanager reaches
# /api/v1/alerts/webhook, which asks it for its token, and netwatch forwards it to Telegram, here a mock of
# the Bot API (scripts/compose_smoke/telegram_mock.sh on alpine's busybox nc,
# reached through telegram.api_base_url; the token is fake and nothing goes to
# the real Telegram); with netwatch stopped, Alertmanager tells the same mock on its
# own that it is down; data (SQLite, Prometheus, Grafana) survives stop/start and
# Prometheus keeps its samples after a kill -9 (WAL replay);
# `down -v` + `up` starts from a clean slate; scripts/restore_stack.sh brings back
# into that clean stack what scripts/backup_stack.sh saved before (SQLite,
# Prometheus TSDB, Grafana, Alertmanager silences), and the script prints the RTO
# and the age of the newest restored Prometheus sample (Objective 16). Always
# torn down (down -v) on exit.
set -euo pipefail
cd "$(dirname "$0")/.."

PROJECT=nwsmoke
IMAGE=netwatch-smoke:local
BUILD=1
[ "${1:-}" = "--no-build" ] && BUILD=0

WORK=$(mktemp -d)
FAILS=0
pass() { echo "  ok   $*"; }
fail() { echo "  FAIL $*"; FAILS=$((FAILS + 1)); }

export COMPOSE_PROJECT_NAME=$PROJECT
export NETWATCH_PORT=${SMOKE_NETWATCH_PORT:-18185} PROMETHEUS_PORT=${SMOKE_PROMETHEUS_PORT:-19190}
export GRAFANA_PORT=${SMOKE_GRAFANA_PORT:-13100} ALERTMANAGER_PORT=${SMOKE_ALERTMANAGER_PORT:-19193}
export KAFKA_PORT=${SMOKE_KAFKA_PORT:-19192} KAFKA_UI_PORT=${SMOKE_KAFKA_UI_PORT:-18181}
# Never let a real bot token from .env reach the smoke stack: a fake one, and the
# Bot API is the mock service of the override
export TELEGRAM_BOT_TOKEN=smoke:not-a-real-token TELEGRAM_CHAT_ID=4242
export TELEGRAM_API_BASE_URL=http://telegram-mock:8081
export NETWATCH_CONFIG_FILE=$WORK/netwatch.yaml

cat >"$WORK/override.yaml" <<EOF
services:
  netwatch: {image: $IMAGE, build: !reset null, container_name: !reset null}
  prometheus: {container_name: !reset null}
  grafana: {container_name: !reset null}
  alertmanager: {container_name: !reset null}
  kafka: {container_name: !reset null}
  kafka-ui: {container_name: !reset null}
  telegram-mock:
    image: alpine:latest
    command: ["nc", "-lk", "-p", "8081", "-e", "/mock.sh"]
    volumes: ["$PWD/scripts/compose_smoke/telegram_mock.sh:/mock.sh:ro"]
networks:
  default: {name: ${PROJECT}-network}
EOF
compose() { docker compose -f compose.yaml -f "$WORK/override.yaml" --profile full "$@"; }
cleanup() {
  compose down -v >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT

# Test config: the example plus two random tokens, that of this script and that of Alertmanager, as
# scripts/api_token.py leaves it: the value in the environment, and its name in the configuration
TOKEN=$(python3 -c 'import secrets; print(secrets.token_hex(24))')
NETWATCH_ALERTMANAGER_TOKEN=nw_$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')
export NETWATCH_ALERTMANAGER_TOKEN
python3 - "$TOKEN" "$NETWATCH_CONFIG_FILE" <<'PY'
import pathlib, sys
token, out = sys.argv[1], sys.argv[2]
s = pathlib.Path("config.example.yaml").read_text()
s = s.replace("  tokens: {}\n", f'  tokens:\n    "{token}":\n      username: "smoke"\n'
              '      role: "administrator"\n      permissions: ["Read", "Write", "Configure", "Admin"]\n'
              '    "${NETWATCH_ALERTMANAGER_TOKEN}":\n      username: "alertmanager"\n'
              '      role: "operator"\n      permissions: ["Read", "Write"]\n', 1)
# Forward Alertmanager notifications to Telegram (the mock)
old = "telegram:\n  enabled: false\n"
assert old in s, "telegram section not found"
s = s.replace(old, "telegram:\n  enabled: true\n", 1)
s = s.replace("  forward_alertmanager: false\n", "  forward_alertmanager: true\n", 1)
pathlib.Path(out).write_text(s)
PY

j() { python3 -I -c "import json,sys; d=json.load(sys.stdin); print($1)"; }
api() { curl -sf -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:$NETWATCH_PORT$1"; }
# prom QUERY [EVAL_TIME]
prom() {
  curl -sf --get "http://127.0.0.1:$PROMETHEUS_PORT/api/v1/query" --data-urlencode "query=$1" \
    ${2:+--data-urlencode "time=$2"}
}
graf() { curl -sf -u admin:admin "http://127.0.0.1:$GRAFANA_PORT$1"; }

wait_healthy() {
  local s=""
  for _ in $(seq 1 90); do
    s=$(docker inspect -f '{{.State.Health.Status}}' "${PROJECT}-netwatch-1" 2>/dev/null || true)
    [ "$s" = healthy ] && return 0
    sleep 2
  done
  return 1
}
wait_grafana() {
  for _ in $(seq 1 60); do
    [ "$(graf /api/search 2>/dev/null | j 'len([x for x in d if x["type"] == "dash-db"])' 2>/dev/null || echo 0)" -gt 0 ] && return 0
    sleep 2
  done
  return 1
}
wait_scraped() {
  for _ in $(seq 1 30); do
    [ "$(prom 'up{job="netwatch"}' | j 'd["data"]["result"][0]["value"][1] if d["data"]["result"] else 0' 2>/dev/null)" = 1 ] && return 0
    sleep 2
  done
  return 1
}

if [ "$BUILD" -eq 1 ]; then
  echo "== docker build -t $IMAGE"
  docker build -q -t "$IMAGE" . >/dev/null
fi

echo "== up (project $PROJECT, netwatch on :$NETWATCH_PORT)"
compose up -d >/dev/null 2>&1
wait_healthy && pass "netwatch healthy" || fail "netwatch not healthy"
running=$(compose ps --format '{{.State}}' | grep -c running || true)
[ "$running" -eq 7 ] && pass "7/7 services running (6 + Telegram mock)" || fail "$running/7 services running"

compose exec -T netwatch netwatch monitor ping 127.0.0.1 | grep '"success":true' >/dev/null \
  && pass "ICMP works in the container" || fail "ICMP does not work in the container"
compose exec -T netwatch netwatch config validate --config /data/netwatch.yaml >/dev/null 2>&1 \
  && pass "netwatch config validate" || fail "netwatch config validate"

wait_scraped && pass "Prometheus scrapes netwatch" || fail "netwatch target not up"
rules=$(curl -sf "http://127.0.0.1:$PROMETHEUS_PORT/api/v1/rules" | j 'sum(len(g["rules"]) for g in d["data"]["groups"])' || echo 0)
[ "$rules" -gt 0 ] && pass "Prometheus loaded $rules rules" || fail "no rules loaded"
wait_grafana || true
expected=$(find grafana/dashboards -name '*.json' | wc -l)
for _ in $(seq 1 30); do
  dashboards=$(graf /api/search | j 'len([x for x in d if x["type"] == "dash-db"])' || echo 0)
  [ "$dashboards" -ge "$expected" ] && break
  sleep 2
done
[ "$dashboards" -eq "$expected" ] && pass "Grafana provisioned $dashboards/$expected dashboards" \
  || fail "Grafana provisioned $dashboards/$expected dashboards"
uid=$(graf /api/datasources | j 'd[0]["uid"]' || echo none)
up=$(graf "/api/datasources/proxy/uid/$uid/api/v1/query?query=up%7Bjob%3D%22netwatch%22%7D" | j 'd["data"]["result"][0]["value"][1]' || echo 0)
[ "$up" = 1 ] && pass "Grafana queries Prometheus" || fail "Grafana datasource query"

now=$(date -u +%Y-%m-%dT%H:%M:%SZ)
curl -sf -X POST "http://127.0.0.1:$ALERTMANAGER_PORT/api/v2/alerts" -H 'Content-Type: application/json' \
  -d "[{\"labels\":{\"alertname\":\"NetwatchSmoke\",\"severity\":\"critical\",\"instance\":\"smoke\"},\"startsAt\":\"$now\"}]" >/dev/null
got=0
for _ in $(seq 1 30); do
  got=$(api /api/v1/alerts/received | j 'sum(1 for n in d["items"] for a in n["payload"]["alerts"] if a["labels"].get("alertname") == "NetwatchSmoke")' || echo 0)
  [ "$got" -ge 1 ] && break
  sleep 2
done
[ "$got" -ge 1 ] && pass "Alertmanager delivered to /api/v1/alerts/webhook" || fail "alert not received by netwatch"
code=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' -d '{"alerts":[]}' \
  "http://127.0.0.1:$NETWATCH_PORT/api/v1/alerts/webhook")
[ "$code" = 401 ] && pass "nobody else can: without a token, HTTP 401" || fail "the webhook without a token: HTTP $code"
# netwatch must be talking to the mock: then the fake token never leaves the stack
if docker logs "${PROJECT}-netwatch-1" 2>&1 | grep "Telegram Bot API base URL: http://telegram-mock:8081" >/dev/null; then
  sent=0
  for _ in $(seq 1 15); do
    sent=$(compose exec -T telegram-mock cat /tmp/messages.jsonl 2>/dev/null | grep -c NetwatchSmoke || true)
    [ "$sent" -ge 1 ] && break
    sleep 2
  done
  [ "$sent" -ge 1 ] && pass "netwatch forwarded the alert to Telegram (mock Bot API)" \
    || fail "alert not forwarded to the Telegram mock"
  forwarded=$(api /api/v1/alerts/received | j 'any(n.get("forwarded") for n in d["items"])' || echo False)
  [ "$forwarded" = True ] && pass "received alert marked as forwarded" || fail "received alert not marked forwarded"
else
  fail "netwatch does not use the Telegram mock (telegram.api_base_url)"
fi

echo "== netwatch down"
compose stop netwatch >/dev/null 2>&1
# What Prometheus sends after a minute without an answer (prometheus/tests/ checks that it does)
now=$(date -u +%Y-%m-%dT%H:%M:%SZ)
curl -sf -X POST "http://127.0.0.1:$ALERTMANAGER_PORT/api/v2/alerts" -H 'Content-Type: application/json' \
  -d "[{\"labels\":{\"alertname\":\"NetwatchDown\",\"severity\":\"critical\",\"job\":\"netwatch\",\"instance\":\"netwatch:8080\"},\"startsAt\":\"$now\"}]" >/dev/null
told=0
for _ in $(seq 1 15); do
  told=$(compose exec -T telegram-mock grep -c 'Netwatch no responde' /tmp/messages.jsonl 2>/dev/null || true)
  [ "${told:-0}" -ge 1 ] && break
  sleep 2
done
[ "${told:-0}" -ge 1 ] && pass "Alertmanager tells Telegram that netwatch is down" \
  || fail "nobody told Telegram that netwatch is down"
# start.sh takes the token out of the log, line by line: nothing may stay behind in the filter
docker logs "${PROJECT}-alertmanager-1" 2>&1 | grep "Listening on" >/dev/null \
  && pass "Alertmanager writes its log" || fail "the log of Alertmanager is empty"
compose start netwatch >/dev/null 2>&1
wait_healthy || fail "netwatch not healthy after being stopped"

sid=$(curl -sf -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"entity_type":"device","reason":"compose smoke","duration_minutes":120}' \
  "http://127.0.0.1:$NETWATCH_PORT/api/v1/silences" | j 'd["id"]' || echo none)
# Samples of the hour before EVAL_TIME: evaluated before the stop, it only counts
# history, which a restart must not lose.
samples() { prom 'count_over_time(up{job="netwatch"}[1h])' "${1:-}" | j 'int(d["data"]["result"][0]["value"][1]) if d["data"]["result"] else 0' || echo 0; }
for _ in $(seq 1 30); do
  mark=$(date +%s)
  first=$(samples "$mark")
  [ "$first" -ge 3 ] && break
  sleep 2
done
curl -sf -u admin:admin -X POST -H 'Content-Type: application/json' -d '{"title":"smoke-marker"}' \
  "http://127.0.0.1:$GRAFANA_PORT/api/folders" >/dev/null

echo "== stop / start"
compose stop >/dev/null 2>&1
compose start >/dev/null 2>&1
wait_healthy || fail "netwatch not healthy after restart"
wait_scraped || fail "netwatch not scraped after restart"
wait_grafana || true
api "/api/v1/silences?active=true" | j "any(s['id'] == '$sid' for s in d['items'])" | grep True >/dev/null \
  && pass "SQLite data kept" || fail "silence lost after restart"
after=$(samples "$mark")
[ "$first" -ge 3 ] && [ "$after" -ge "$first" ] && pass "Prometheus data kept ($first -> $after samples)" \
  || fail "Prometheus history lost ($first -> $after samples)"
graf /api/folders | j 'any(f["title"] == "smoke-marker" for f in d)' | grep True >/dev/null \
  && pass "Grafana data kept" || fail "Grafana folder lost"

echo "== kill -9 Prometheus"
# What a crash loses: Prometheus replays its WAL on start
kmark=$(date +%s)
kbefore=$(samples "$kmark")
docker kill --signal KILL "${PROJECT}-prometheus-1" >/dev/null
docker start "${PROJECT}-prometheus-1" >/dev/null
wait_scraped || fail "Prometheus not back after kill -9"
kafter=$(samples "$kmark")
[ "$kbefore" -ge 1 ] && [ "$kafter" -ge "$kbefore" ] \
  && pass "Prometheus WAL replayed after kill -9 ($kbefore -> $kafter samples)" \
  || fail "Prometheus samples lost after kill -9 ($kbefore -> $kafter)"
knewest=$(prom 'timestamp(up{job="netwatch"})' "$kmark" \
  | j 'float(d["data"]["result"][0]["value"][1]) if d["data"]["result"] else 0' || echo 0)
echo "  info newest Prometheus sample kept by the WAL: $(python3 -c "print(f'{$kmark - $knewest:.0f}')") s before the kill"

echo "== backup_stack.sh"
# A silence in Alertmanager too: restore_stack.sh recreates it through the API
starts=$(date -u +%Y-%m-%dT%H:%M:%SZ)
ends=$(date -u -d '+2 hours' +%Y-%m-%dT%H:%M:%SZ)
curl -sf -X POST "http://127.0.0.1:$ALERTMANAGER_PORT/api/v2/silences" -H 'Content-Type: application/json' \
  -d "{\"matchers\":[{\"name\":\"alertname\",\"value\":\"NetwatchDrill\",\"isRegex\":false}],\"startsAt\":\"$starts\",\"endsAt\":\"$ends\",\"createdBy\":\"compose smoke\",\"comment\":\"stack backup drill\"}" \
  >/dev/null || fail "Alertmanager silence not created"
bmark=$(date +%s)
before=$(samples "$bmark")
backup=""
# An older backup that --keep 1 has to remove
mkdir -p "$WORK/backups/stack-20000101T000000Z"
b0=$(date +%s.%N)
if backup=$(scripts/backup_stack.sh --project "$PROJECT" --out "$WORK/backups" --keep 1 2>"$WORK/backup.log"); then
  pass "backup_stack.sh in $(python3 -c "import time; print(f'{time.time() - $b0:.1f}')") s: $(cd "$backup" && ls | tr '\n' ' ')"
else
  fail "backup_stack.sh: $(tail -n 3 "$WORK/backup.log")"
fi
taken=$(date +%s)
[ ! -e "$WORK/backups/stack-20000101T000000Z" ] && [ -n "$backup" ] && [ -d "$backup" ] \
  && pass "--keep 1 removed the older backup" || fail "--keep 1 did not keep exactly the new backup"

echo "== down -v / up"
compose down -v >/dev/null 2>&1
left=$(docker volume ls -q | grep -c "^${PROJECT}_" || true)
[ "$left" -eq 0 ] && pass "down -v removed the volumes" || fail "$left volumes left"
compose up -d >/dev/null 2>&1
wait_healthy || fail "netwatch not healthy after down -v"
[ "$(api /api/v1/silences | j 'd["total"]' || echo -1)" -eq 0 ] && pass "clean slate after up" || fail "old silences after down -v"

echo "== restore_stack.sh into the clean stack"
t0=$(date +%s.%N)
if [ -n "$backup" ] && scripts/restore_stack.sh "$backup" --project "$PROJECT" --force >"$WORK/restore.log" 2>&1; then
  pass "restore_stack.sh"
else
  fail "restore_stack.sh: $(tail -n 3 "$WORK/restore.log")"
fi
wait_healthy || fail "netwatch not healthy after restore"
wait_scraped || fail "netwatch not scraped after restore"
wait_grafana || true
api "/api/v1/silences?active=true" | j "any(s['id'] == '$sid' for s in d['items'])" | grep True >/dev/null \
  && pass "SQLite restored (silence)" || fail "silence not restored"
restored=$(samples "$bmark")
[ "$before" -ge 3 ] && [ "$restored" -ge "$before" ] \
  && pass "Prometheus restored ($before -> $restored samples of the hour before the backup)" \
  || fail "Prometheus history not restored ($before -> $restored samples)"
graf /api/folders | j 'any(f["title"] == "smoke-marker" for f in d)' | grep True >/dev/null \
  && pass "Grafana restored (folder)" || fail "Grafana folder not restored"
amsil=$(curl -sf "http://127.0.0.1:$ALERTMANAGER_PORT/api/v2/silences" \
  | j 'sum(1 for s in d if s["status"]["state"] == "active" and any(m["value"] == "NetwatchDrill" for m in s["matchers"]))' \
  || echo 0)
[ "$amsil" -ge 1 ] && pass "Alertmanager silence restored" || fail "Alertmanager silence not restored"
rto=$(python3 -c "import time; print(f'{time.time() - $t0:.1f}')")
newest=$(prom 'timestamp(up{job="netwatch"})' "$taken" \
  | j 'float(d["data"]["result"][0]["value"][1]) if d["data"]["result"] else 0' || echo 0)
age=$(python3 -c "print(f'{$taken - $newest:.0f}')")
echo "  info RTO (restore_stack.sh until every check above passed): $rto s"
echo "  info newest restored Prometheus sample: $age s before the backup ended (RPO = backup interval + that)"

echo
if [ "$FAILS" -eq 0 ]; then echo "compose smoke: all checks passed"; else echo "compose smoke: $FAILS check(s) failed"; fi
exit $(( FAILS > 0 ))
