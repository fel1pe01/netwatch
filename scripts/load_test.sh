#!/usr/bin/env bash
# scripts/load_test.sh — Prueba de carga (objetivo 8). Manual: no va en la CI, cuyos
# runners compartidos dan tiempos poco fiables.
#
# Arranca el binario con LOAD_CHECKS checks TCP sintéticos (1000 por defecto, cada
# LOAD_INTERVAL s) contra un destino local y, mientras se ejecutan, LOAD_CLIENTS
# clientes piden la API sin pausa durante LOAD_SECONDS. Mide la latencia de la API
# (p50/p95/p99/máx.), los errores, el RSS máximo del proceso, los resultados de check
# escritos y las ejecuciones saltadas por el scheduler.
#
# Salida: 0 si p99 < LOAD_P99_MS (100), RSS máximo < LOAD_RSS_MB (500), sin errores
# HTTP y con al menos una ronda completa de checks escrita; 1 si no; 2 si no pudo
# empezar.
#
# Variables: NETWATCH_BIN (target/release/netwatch), LOAD_CHECKS (1000),
# LOAD_INTERVAL (10), LOAD_SECONDS (60), LOAD_CLIENTS (16), LOAD_CONCURRENCY (50,
# scheduler.concurrency), LOAD_P99_MS (100), LOAD_RSS_MB (500).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${NETWATCH_BIN:-${CARGO_TARGET_DIR:-$ROOT/target}/release/netwatch}"
CHECKS="${LOAD_CHECKS:-1000}"
INTERVAL="${LOAD_INTERVAL:-10}"
SECONDS_LOAD="${LOAD_SECONDS:-60}"
CLIENTS="${LOAD_CLIENTS:-16}"
CONCURRENCY="${LOAD_CONCURRENCY:-50}"
P99_MS="${LOAD_P99_MS:-100}"
RSS_MB="${LOAD_RSS_MB:-500}"

for dep in python3 curl; do
  command -v "$dep" >/dev/null || { echo "falta $dep" >&2; exit 2; }
done
[ -x "$BIN" ] || { echo "no hay binario en $BIN (cargo build --release)" >&2; exit 2; }
for v in "$CHECKS" "$INTERVAL" "$SECONDS_LOAD" "$CLIENTS" "$CONCURRENCY" "$P99_MS" "$RSS_MB"; do
  [[ "$v" =~ ^[1-9][0-9]*$ ]] || { echo "valor no válido: $v (entero positivo)" >&2; exit 2; }
done
BIN="$(realpath "$BIN")"

TMP="$(mktemp -d)"
SERVER_PID=""
LISTENER_PID=""
cleanup() {
  for pid in "$SERVER_PID" "$LISTENER_PID"; do
    if [ -n "$pid" ]; then
      kill "$pid" 2>/dev/null || true
      wait "$pid" 2>/dev/null || true
    fi
  done
  rm -rf "$TMP"
}
trap cleanup EXIT

# Destino de los checks: acepta y cierra conexiones hasta que se le mata.
python3 - "$TMP/listener.port" <<'LISTENER' &
import socket, sys
s = socket.socket()
s.bind(("127.0.0.1", 0))
s.listen(4096)
open(sys.argv[1], "w").write(str(s.getsockname()[1]))
while True:
    s.accept()[0].close()
LISTENER
LISTENER_PID=$!
for _ in $(seq 50); do [ -s "$TMP/listener.port" ] && break; sleep 0.1; done
[ -s "$TMP/listener.port" ] || { echo "no arrancó el destino TCP" >&2; exit 2; }

TOKEN="load-$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
API_PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')"

# Configuración en JSON (YAML la acepta tal cual).
python3 - "$TMP/load.yaml" "$API_PORT" "$TMP/load.sqlite" "$TOKEN" "$(cat "$TMP/listener.port")" \
  "$CHECKS" "$INTERVAL" "$CONCURRENCY" <<'CONFIG'
import json, sys
out, api_port, db, token, target_port, checks, interval, concurrency = sys.argv[1:]
config = {
    "agent": {"name": "load", "listen": f"127.0.0.1:{api_port}"},
    "storage": {"path": db},
    "metrics": {"enabled": True},
    "api": {"enabled": True},
    "logging": {"level": "warn"},
    "discovery": {"enabled": False, "interval": 300},
    "health": {"interval": 15},
    "snmp": {"enabled": False, "interval": 60},
    "scheduler": {"concurrency": int(concurrency)},
    "capacity": {"enabled": False, "interval": 3600},
    "anomaly": {
        "enabled": False, "interval": 300, "min_samples": 10,
        "lookback_window_seconds": 3600, "sensitivity": 1.0, "min_z_score": 3.0,
        "enable_spike_detection": True, "enable_drift_detection": True,
        "enable_pattern_break_detection": False, "anomaly_cooldown_seconds": 300,
        "min_absolute_change": 10.0,
    },
    "alert": {"enabled": False, "interval": 60, "rules": []},
    "synthetic_checks": {
        "enabled": True,
        "interval": int(interval),
        "checks": [
            {"id": f"load-{i:04d}", "name": f"Load {i}", "check_type": "tcp",
             "target": "127.0.0.1", "port": int(target_port), "timeout_ms": 2000,
             "enabled": True}
            for i in range(int(checks))
        ],
    },
    "telegram": {"enabled": False, "bot_token": "", "chat_id": "", "parse_mode": "HTML",
                 "timeout_seconds": 10, "max_retries": 3, "retry_backoff_seconds": 5},
    "telegram_bot": {"commands_enabled": False, "polling_timeout_seconds": 30,
                     "per_user_rate_limit": 20, "per_chat_rate_limit": 20, "max_rows": 50,
                     "command_timeout_seconds": 5, "max_concurrent_commands": 3},
    "auth": {"enabled": True,
             "tokens": {token: {"username": "load", "role": "viewer", "permissions": ["Read"]}},
             "public_paths": ["/health", "/metrics"], "token_header": "Authorization"},
    "tls": {"enabled": False},
    "ssrf": {"enabled": True, "allow_loopback": True, "allow_private_ips": False},
    "rate_limit": {"enabled": False},
}
open(out, "w").write(json.dumps(config, indent=1))
CONFIG

# Arranca desde $TMP (sin el .env del repositorio) y sin variables que pisen la configuración.
( cd "$TMP" && exec env -u NETWATCH_STORAGE_PATH -u NETWATCH_LISTEN -u NETWATCH_LOG_LEVEL \
    -u TELEGRAM_BOT_TOKEN -u TELEGRAM_CHAT_ID -u TELEGRAM_ALLOWED_USER_IDS \
    "$BIN" --config "$TMP/load.yaml" ) >"$TMP/server.log" 2>&1 &
SERVER_PID=$!
for _ in $(seq 300); do
  if ! kill -0 "$SERVER_PID" 2>/dev/null; then
    cat "$TMP/server.log" >&2
    echo "netwatch terminó al arrancar" >&2
    exit 2
  fi
  curl -fsS --max-time 2 "http://127.0.0.1:$API_PORT/health" >/dev/null 2>&1 && break
  sleep 0.1
done
curl -fsS --max-time 2 "http://127.0.0.1:$API_PORT/health" >/dev/null 2>&1 \
  || { cat "$TMP/server.log" >&2; echo "netwatch no respondió en 30 s" >&2; exit 2; }

echo "netwatch: $CHECKS checks TCP cada $INTERVAL s (scheduler.concurrency=$CONCURRENCY);" \
  "$CLIENTS clientes contra la API durante $SECONDS_LOAD s"

set +e
python3 - "$API_PORT" "$TOKEN" "$SERVER_PID" "$SECONDS_LOAD" "$CLIENTS" "$CHECKS" "$INTERVAL" \
  "$P99_MS" "$RSS_MB" <<'LOAD'
import http.client, json, sys, threading, time

port, token, pid = int(sys.argv[1]), sys.argv[2], sys.argv[3]
duration, clients, checks, interval = (int(v) for v in sys.argv[4:8])
p99_limit, rss_limit = float(sys.argv[8]), float(sys.argv[9])
paths = ["/health", "/api/v1/checks?limit=50", "/api/v1/incidents", "/api/v1/silences",
         "/api/v1/topology", "/metrics"]
headers = {"Authorization": f"Bearer {token}"}

def rss_kb(field):
    with open(f"/proc/{pid}/status") as f:
        for line in f:
            if line.startswith(field + ":"):
                return int(line.split()[1])
    return 0

latencies, errors, lock = {p: [] for p in paths}, [], threading.Lock()
stop = time.monotonic() + duration
rss_peak = [0]

def client(n):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    i = n
    while time.monotonic() < stop:
        path = paths[i % len(paths)]
        i += 1
        start = time.perf_counter()
        try:
            conn.request("GET", path, headers=headers)
            response = conn.getresponse()
            response.read()
            status = response.status
        except Exception as e:  # conexión cerrada o timeout: se cuenta y se reabre
            status = repr(e)
            conn.close()
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        elapsed = (time.perf_counter() - start) * 1000
        with lock:
            if status == 200:
                latencies[path].append(elapsed)
            else:
                errors.append((path, status))

def sampler():
    while time.monotonic() < stop:
        rss_peak[0] = max(rss_peak[0], rss_kb("VmRSS"))
        time.sleep(0.5)

started = time.monotonic()
threads = [threading.Thread(target=client, args=(n,)) for n in range(clients)]
threads.append(threading.Thread(target=sampler))
for t in threads:
    t.start()
for t in threads:
    t.join()
elapsed = time.monotonic() - started

def pct(values, q):
    values = sorted(values)
    return values[min(len(values) - 1, int(round(q / 100 * (len(values) - 1))))] if values else float("nan")

everything = [v for vs in latencies.values() for v in vs]
print(f"\n{'endpoint':<28}{'n':>8}{'p50 ms':>9}{'p95 ms':>9}{'p99 ms':>9}{'max ms':>9}")
for path in paths + ["(todas)"]:
    vs = everything if path == "(todas)" else latencies[path]
    print(f"{path:<28}{len(vs):>8}{pct(vs, 50):>9.1f}{pct(vs, 95):>9.1f}{pct(vs, 99):>9.1f}"
          f"{max(vs) if vs else float('nan'):>9.1f}")
print(f"\npeticiones: {len(everything)} correctas, {len(errors)} con error, "
      f"{len(everything) / elapsed:.0f}/s")
for path, status in errors[:5]:
    print(f"  error: {path} -> {status}")

conn = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
conn.request("GET", "/api/v1/checks?limit=1", headers=headers)
written = json.loads(conn.getresponse().read())["total"]
conn.request("GET", "/metrics")
metrics = conn.getresponse().read().decode()
skipped = sum(float(l.rsplit(" ", 1)[1]) for l in metrics.splitlines()
              if l.startswith("netwatch_scheduler_skipped_total{") and "synthetic_check_" in l)
rounds = elapsed / interval
hwm = rss_kb("VmHWM")
print(f"resultados de check escritos: {written} (≈ {written / checks:.1f} rondas de {checks}; "
      f"esperadas ≈ {rounds:.1f}); ejecuciones saltadas por el scheduler: {skipped:.0f}")
print(f"RSS máximo: {max(rss_peak[0], hwm) / 1024:.1f} MB (VmHWM {hwm / 1024:.1f} MB)")

p99 = pct(everything, 99)
failures = []
if not p99 < p99_limit:
    failures.append(f"p99 {p99:.1f} ms >= {p99_limit:.0f} ms")
if not max(rss_peak[0], hwm) / 1024 < rss_limit:
    failures.append(f"RSS {max(rss_peak[0], hwm) / 1024:.1f} MB >= {rss_limit:.0f} MB")
if errors:
    failures.append(f"{len(errors)} peticiones con error")
if written < checks:
    failures.append(f"solo {written} resultados: no se completó ni una ronda de {checks} checks")
print("\nRESULTADO: " + ("OK" if not failures else "FALLA: " + "; ".join(failures)))
sys.exit(1 if failures else 0)
LOAD
rc=$?
set -e
if [ "$rc" -ne 0 ]; then
  echo "--- últimas líneas del servidor ---"
  tail -20 "$TMP/server.log"
fi
exit "$rc"
