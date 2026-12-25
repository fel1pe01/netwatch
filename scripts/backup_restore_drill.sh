#!/usr/bin/env bash
# scripts/backup_restore_drill.sh — Simulacro automático de backup y restauración.
#
# Crea una base con el esquema real (migrations/*.sql) y datos, la respalda mientras
# hay un escritor activo, restaura en otra ruta y comprueba: filas idénticas, rechazo
# de archivos manipulados, negativa a sobrescribir sin --force, retención (--keep) y
# cifrado (con gpg; sin él lo omite y lo dice). No necesita Docker; sí python3.
#
# Con NETWATCH_BIN (p. ej. NETWATCH_BIN=target/release/netwatch) hace además el
# simulacro con el binario real: netwatch genera datos (resultados de un check TCP y
# un silencio creado por la API), se respalda en caliente, se borra la base, se
# restaura y la API debe servir esos datos. Mide el RTO (de empezar la restauración a
# la primera respuesta de la API con los datos). Necesita curl.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=scripts/backup_crypto.sh
. "$ROOT/scripts/backup_crypto.sh"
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

fail() { echo "FAIL: $*" >&2; exit 1; }
ok()   { echo "ok: $*"; }
now()  { python3 -c 'import time; print(time.time())'; }

python3 - "$ROOT/migrations" "$TMP/live.sqlite" <<'PY'
import glob, sqlite3, sys
con = sqlite3.connect(sys.argv[2])
con.execute("PRAGMA journal_mode=WAL")
for f in sorted(glob.glob(sys.argv[1] + "/*.sql")):
    con.executescript(open(f).read())
cols = [r[1] for r in con.execute("PRAGMA table_info(check_results)")]
required = [r for r in con.execute("PRAGMA table_info(check_results)") if r[3] and r[4] is None]
for i in range(200):
    values = {}
    for r in required:
        name, ctype = r[1], (r[2] or "").upper()
        values[name] = i if "INT" in ctype else f"{name}-{i}"
    con.execute(
        f"INSERT INTO check_results ({','.join(values)}) VALUES ({','.join('?' * len(values))})",
        list(values.values()),
    )
con.commit()
con.close()
PY
ok "base de origen creada con el esquema real"

# Escritor activo durante el backup (la base está en modo WAL).
python3 - "$TMP/live.sqlite" <<'PY' &
import sqlite3, sys, time
con = sqlite3.connect(sys.argv[1], timeout=30)
con.execute("BEGIN")
con.execute("SELECT COUNT(*) FROM check_results").fetchone()
time.sleep(2)
con.rollback()
PY
WRITER=$!
sleep 0.5

ARCHIVE="$("$ROOT/scripts/backup.sh" --db "$TMP/live.sqlite" --out "$TMP/out")"
wait "$WRITER"
[ -f "$ARCHIVE" ] || fail "no se generó el archivo de backup"
ok "backup creado: $(basename "$ARCHIVE")"

"$ROOT/scripts/restore.sh" "$ARCHIVE" --db "$TMP/restored.sqlite" >/dev/null
orig="$(python3 -c "import sqlite3,sys; print(sqlite3.connect(sys.argv[1]).execute('SELECT COUNT(*) FROM check_results').fetchone()[0])" "$TMP/live.sqlite")"
rest="$(python3 -c "import sqlite3,sys; print(sqlite3.connect(sys.argv[1]).execute('SELECT COUNT(*) FROM check_results').fetchone()[0])" "$TMP/restored.sqlite")"
[ "$orig" = "$rest" ] && [ "$rest" = "200" ] || fail "filas distintas: origen=$orig restaurada=$rest"
ok "restauración idéntica ($rest filas en check_results)"

if "$ROOT/scripts/restore.sh" "$ARCHIVE" --db "$TMP/restored.sqlite" >/dev/null 2>&1; then
  fail "restore sobrescribió el destino sin --force"
fi
ok "se niega a sobrescribir sin --force"

"$ROOT/scripts/restore.sh" "$ARCHIVE" --db "$TMP/restored.sqlite" --force >/dev/null
ls "$TMP"/restored.sqlite.pre-restore-* >/dev/null 2>&1 || fail "no se conservó la base anterior"
ok "--force conserva la base anterior"

# Archivo manipulado: se altera la base dentro del tar y debe ser rechazado.
mkdir "$TMP/tamper"
tar -xzf "$ARCHIVE" -C "$TMP/tamper"
printf 'x' | dd of="$TMP/tamper/netwatch.sqlite" bs=1 seek=100 conv=notrunc 2>/dev/null
tar -C "$TMP/tamper" -czf "$TMP/tampered.tar.gz" netwatch.sqlite MANIFEST.json
if "$ROOT/scripts/restore.sh" "$TMP/tampered.tar.gz" --db "$TMP/never.sqlite" >/dev/null 2>&1; then
  fail "restore aceptó un backup manipulado"
fi
[ ! -e "$TMP/never.sqlite" ] || fail "se creó el destino con un backup manipulado"
ok "backup manipulado rechazado sin tocar el destino"

# Retención: tras 3 backups más con --keep 2 deben quedar 2.
for _ in 1 2 3; do
  sleep 1
  "$ROOT/scripts/backup.sh" --db "$TMP/live.sqlite" --out "$TMP/out" --keep 2 >/dev/null
done
count="$(ls -1 "$TMP"/out/netwatch-*.tar.gz | wc -l)"
[ "$count" -eq 2 ] || fail "retención: esperados 2 backups, hay $count"
ok "retención --keep 2"

# Cifrado: sin la frase, con otra o con un byte cambiado no se restaura nada.
if command -v gpg >/dev/null; then
  (umask 077; echo "la frase del simulacro" >"$TMP/pass"; echo "otra frase" >"$TMP/other")
  "$ROOT/scripts/backup.sh" --db "$TMP/live.sqlite" --out "$TMP/enc" >/dev/null
  sleep 1
  SECRET="$("$ROOT/scripts/backup.sh" --db "$TMP/live.sqlite" --out "$TMP/enc" --keep 1 --passphrase-file "$TMP/pass")"
  [ "$(ls "$TMP/enc")" = "$(basename "$SECRET")" ] || fail "--keep 1 debía dejar solo el cifrado: $(ls "$TMP/enc")"
  [ "$WINDOWS" -eq 1 ] || [ "$(file_mode "$SECRET")" = "600" ] || fail "el backup cifrado lo pueden leer otros"
  ! tar -tzf "$SECRET" >/dev/null 2>&1 || fail "el backup no está cifrado"
  python3 - "$SECRET" "$TMP/damaged.tar.gz.gpg" <<'PY'
import sys
data = bytearray(open(sys.argv[1], "rb").read())
data[len(data) // 2] ^= 1
open(sys.argv[2], "wb").write(data)
PY
  refused() { # refused <motivo> <argumentos de restore.sh>
    local why="$1"; shift
    ! "$ROOT/scripts/restore.sh" "$@" --db "$TMP/secret.sqlite" >/dev/null 2>&1 || fail "restore aceptó $why"
    [ ! -e "$TMP/secret.sqlite" ] || fail "se creó el destino con $why"
  }
  refused "un cifrado sin la frase" "$SECRET"
  refused "otra frase" "$SECRET" --passphrase-file "$TMP/other"
  refused "un cifrado dañado" "$TMP/damaged.tar.gz.gpg" --passphrase-file "$TMP/pass"
  # Para hacerlo no hace falta saber la frase, y gpg no se queja al abrirlo
  (umask 077; mkdir "$TMP/gnupg")
  "$ROOT/scripts/backup.sh" --db "$TMP/live.sqlite" --out "$TMP/plain" >/dev/null
  gpg --homedir "$TMP/gnupg" --no-autostart --batch --quiet --output "$TMP/plain.tar.gz.gpg" \
    --store "$TMP"/plain/netwatch-*.tar.gz
  refused "uno que no está cifrado" "$TMP/plain.tar.gz.gpg" --passphrase-file "$TMP/pass"
  if [ "$WINDOWS" -eq 0 ]; then
    chmod 644 "$TMP/pass"
    refused "una frase que leen otros" "$SECRET" --passphrase-file "$TMP/pass"
    chmod 600 "$TMP/pass"
  fi
  BACKUP_PASSPHRASE_FILE="$TMP/pass" "$ROOT/scripts/restore.sh" "$SECRET" --db "$TMP/secret.sqlite" >/dev/null
  rows="$(python3 -c "import sqlite3,sys; print(sqlite3.connect(sys.argv[1]).execute('SELECT COUNT(*) FROM check_results').fetchone()[0])" "$TMP/secret.sqlite")"
  [ "$rows" = "200" ] || fail "filas del backup cifrado: $rows"
  ok "backup cifrado: solo se restaura con su frase"
else
  echo "omitido: backup cifrado (falta gpg)"
fi

# --- Con el binario: la API sirve los datos restaurados -------------------------
if [ -z "${NETWATCH_BIN:-}" ]; then
  echo "omitido: simulacro con la API (NETWATCH_BIN=target/release/netwatch para hacerlo)"
  echo "Simulacro de backup/restore: OK"
  exit 0
fi
[ -x "$NETWATCH_BIN" ] || fail "NETWATCH_BIN no es un ejecutable: $NETWATCH_BIN"
command -v curl >/dev/null || fail "falta curl"
BIN="$(cd "$(dirname "$NETWATCH_BIN")" && pwd)/$(basename "$NETWATCH_BIN")"
TOKEN="drill-$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
API_PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')"
API="http://127.0.0.1:$API_PORT"

# Destino del check TCP: acepta y cierra conexiones hasta que se le mata.
python3 - "$TMP/listener.port" <<'LISTENER' &
import socket, sys
s = socket.socket()
s.bind(("127.0.0.1", 0))
s.listen(64)
open(sys.argv[1], "w").write(str(s.getsockname()[1]))
while True:
    s.accept()[0].close()
LISTENER
LISTENER_PID=$!
for _ in $(seq 50); do [ -s "$TMP/listener.port" ] && break; sleep 0.1; done
[ -s "$TMP/listener.port" ] || fail "no arrancó el destino TCP"

cat > "$TMP/api.yaml" <<CONFIG
agent: {name: "drill", listen: "127.0.0.1:$API_PORT"}
storage: {path: "api.sqlite"}
metrics: {enabled: true}
api: {enabled: true}
logging: {level: "warn"}
discovery: {enabled: false, interval: 300}
health: {interval: 15}
snmp: {enabled: false, interval: 60}
scheduler: {concurrency: 4}
capacity: {enabled: false, interval: 3600}
anomaly:
  enabled: false
  interval: 300
  min_samples: 10
  lookback_window_seconds: 3600
  sensitivity: 1.0
  min_z_score: 3.0
  enable_spike_detection: true
  enable_drift_detection: true
  enable_pattern_break_detection: false
  anomaly_cooldown_seconds: 300
  min_absolute_change: 10.0
alert: {enabled: false, interval: 60, rules: []}
synthetic_checks:
  enabled: true
  interval: 1
  checks:
    - {id: "drill-tcp", name: "Drill TCP", check_type: "tcp", target: "127.0.0.1",
       port: $(cat "$TMP/listener.port"), timeout_ms: 1000, enabled: true}
telegram: {enabled: false, bot_token: "", chat_id: "", parse_mode: "HTML",
           timeout_seconds: 10, max_retries: 3, retry_backoff_seconds: 5}
telegram_bot: {commands_enabled: false, polling_timeout_seconds: 30, per_user_rate_limit: 20,
               per_chat_rate_limit: 20, max_rows: 50, command_timeout_seconds: 5,
               max_concurrent_commands: 3}
auth:
  enabled: true
  tokens:
    "$TOKEN": {username: "drill", role: "administrator", permissions: ["Read", "Write", "Configure", "Admin"]}
  public_paths: ["/health"]
  token_header: "Authorization"
tls: {enabled: false}
ssrf: {enabled: true, allow_loopback: true, allow_private_ips: false}
rate_limit: {enabled: false}
CONFIG

# Arranca desde $TMP (sin el .env del repositorio) y sin variables que pisen el YAML.
start_server() {
  ( cd "$TMP" && exec env -u NETWATCH_STORAGE_PATH -u NETWATCH_LISTEN -u NETWATCH_LOG_LEVEL \
      -u TELEGRAM_BOT_TOKEN -u TELEGRAM_CHAT_ID -u TELEGRAM_ALLOWED_USER_IDS \
      "$BIN" --config "$TMP/api.yaml" ) >>"$TMP/server.log" 2>&1 &
  SERVER_PID=$!
  for _ in $(seq 200); do
    if ! kill -0 "$SERVER_PID" 2>/dev/null; then
      cat "$TMP/server.log" >&2
      fail "netwatch terminó al arrancar"
    fi
    curl -fsS --max-time 2 "$API/health" >/dev/null 2>&1 && return 0
    sleep 0.1
  done
  cat "$TMP/server.log" >&2
  fail "netwatch no respondió en 20 s"
}
stop_server() {
  kill -TERM "$SERVER_PID"
  wait "$SERVER_PID" || true
  SERVER_PID=""
}
api() { curl -fsS --max-time 5 -H "Authorization: Bearer $TOKEN" "$@"; }
check_ids() {
  api "$API/api/v1/checks?limit=500" \
    | python3 -c 'import json,sys; print("\n".join(sorted(str(i["id"]) for i in json.load(sys.stdin)["items"])))'
}

start_server
for _ in $(seq 100); do
  [ "$(check_ids | wc -l)" -ge 3 ] && break
  sleep 0.2
done
[ "$(check_ids | wc -l)" -ge 3 ] || fail "netwatch no registró resultados del check TCP"
SILENCE="$(api -X POST -H 'Content-Type: application/json' \
  -d '{"entity_id":"drill-tcp","reason":"backup drill","duration_minutes":60}' \
  "$API/api/v1/silences" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
check_ids > "$TMP/before.ids"
ok "netwatch en marcha con datos: $(wc -l < "$TMP/before.ids") resultados de check y el silencio $SILENCE"

# Backup en caliente (netwatch sigue escribiendo), parada y pérdida de la base.
API_ARCHIVE="$("$ROOT/scripts/backup.sh" --db "$TMP/api.sqlite" --out "$TMP/api-out")"
stop_server
rm -f "$TMP/api.sqlite" "$TMP/api.sqlite-wal" "$TMP/api.sqlite-shm"
ok "backup en caliente; netwatch parado y base borrada"

T0="$(now)"
"$ROOT/scripts/restore.sh" "$API_ARCHIVE" --db "$TMP/api.sqlite" >/dev/null
start_server
api "$API/api/v1/silences" > "$TMP/silences.json"
T1="$(now)"
check_ids > "$TMP/after.ids"
missing="$(comm -23 "$TMP/before.ids" "$TMP/after.ids" | wc -l)"
[ "$missing" -eq 0 ] || fail "faltan $missing resultados de check tras restaurar"
python3 -c 'import json,sys; ids=[str(s["id"]) for s in json.load(open(sys.argv[1]))["items"]]; sys.exit(0 if sys.argv[2] in ids else 1)' \
  "$TMP/silences.json" "$SILENCE" || fail "el silencio $SILENCE no está tras restaurar"
ok "la API sirve los datos restaurados ($(wc -l < "$TMP/before.ids") resultados y el silencio)"
ok "RTO medido (restaurar + arrancar + primera respuesta): $(python3 -c 'import sys; print(f"{float(sys.argv[2])-float(sys.argv[1]):.1f}")' "$T0" "$T1") s"
stop_server

echo "Simulacro de backup/restore: OK"
