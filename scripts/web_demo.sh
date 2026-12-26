#!/usr/bin/env bash
# scripts/web_demo.sh — Levanta Netwatch con la interfaz web y Telegram para
# probarlo en local, tomando los secretos del archivo .env.
#
# Lee del .env (sin ejecutarlo; solo estas claves):
#   TELEGRAM_BOT_TOKEN, TELEGRAM_CHAT_ID  Bot y chat/canal de destino (opcionales:
#                                         sin ellos la web funciona, sin envíos).
#   NETWATCH_WEB_TOKEN                    Token de acceso a la web/API (opcional;
#                                         si falta se genera uno aleatorio).
#
# La configuración y la base de datos van a un directorio temporal que se borra
# al salir (Ctrl+C), salvo con --keep. Escucha solo en 127.0.0.1.
#
# Uso: scripts/web_demo.sh [opciones]
#   --port N          Puerto (por defecto 18080)
#   --env-file PATH   Archivo de secretos (por defecto .env en la raíz)
#   --role ROL        operator (por defecto), administrator o viewer
#   --no-forward      No reenviar a Telegram el webhook de Alertmanager
#   --test-webhook    Al arrancar, envía una alerta de prueba al webhook
#   --no-build        No ejecuta cargo build (usa el binario existente)
#   --keep            Conserva el directorio temporal al salir
#   -h, --help        Muestra esta ayuda
#
# Códigos de salida: 0 parada normal, 1 error de uso/arranque.

set -euo pipefail

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PORT=18080
ENV_FILE="${PROJECT_ROOT}/.env"
ROLE="operator"
FORWARD=true
TEST_WEBHOOK=false
BUILD=true
KEEP=false

usage() { sed -n '2,/^# Códigos/p' "$0" | sed 's/^# \{0,1\}//'; }
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
info() { printf '▶ %s\n' "$*"; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --port) PORT="${2:-}"; shift 2 ;;
    --env-file) ENV_FILE="${2:-}"; shift 2 ;;
    --role) ROLE="${2:-}"; shift 2 ;;
    --no-forward) FORWARD=false; shift ;;
    --test-webhook) TEST_WEBHOOK=true; shift ;;
    --no-build) BUILD=false; shift ;;
    --keep) KEEP=true; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die "opción desconocida: $1 (usa --help)" ;;
  esac
done

[[ "$PORT" =~ ^[0-9]+$ ]] && (( PORT > 0 && PORT < 65536 )) || die "puerto no válido: $PORT"
case "$ROLE" in operator|administrator|viewer) ;; *) die "rol no válido: $ROLE" ;; esac
command -v curl >/dev/null || die "falta curl"

# --- Lectura segura del .env (no se hace `source`: no se ejecuta nada) -------
read_env_var() {
  local key="$1" line value
  [[ -f "$ENV_FILE" ]] || return 0
  line="$(grep -E "^[[:space:]]*(export[[:space:]]+)?${key}=" "$ENV_FILE" | tail -n 1 || true)"
  [[ -n "$line" ]] || return 0
  value="${line#*=}"
  value="${value%$'\r'}"
  # Quita comillas envolventes; sin comillas, ignora comentarios al final.
  local double='^"(.*)"[[:space:]]*$' single="^'(.*)'[[:space:]]*\$" # bash 3.2 las quiere aparte
  if [[ "$value" =~ $double ]] || [[ "$value" =~ $single ]]; then
    value="${BASH_REMATCH[1]}"
  else
    value="${value%%[[:space:]]#*}"
    value="${value%"${value##*[![:space:]]}"}"
  fi
  printf '%s' "$value"
}

if [[ -f "$ENV_FILE" ]]; then
  info "Leyendo secretos de ${ENV_FILE}"
else
  info "No existe ${ENV_FILE}: se arranca sin Telegram y con token aleatorio"
fi
TELEGRAM_BOT_TOKEN="$(read_env_var TELEGRAM_BOT_TOKEN)"
TELEGRAM_CHAT_ID="$(read_env_var TELEGRAM_CHAT_ID)"
WEB_TOKEN="$(read_env_var NETWATCH_WEB_TOKEN)"

TOKEN_GENERATED=false
if [[ -z "$WEB_TOKEN" ]]; then
  WEB_TOKEN="$(head -c 32 /dev/urandom | base64 | tr -d '/+=\n' | head -c 40)"
  TOKEN_GENERATED=true
fi
(( ${#WEB_TOKEN} >= 16 )) || die "NETWATCH_WEB_TOKEN debe tener al menos 16 caracteres"

TELEGRAM_ON=false
if [[ -n "$TELEGRAM_BOT_TOKEN" && -n "$TELEGRAM_CHAT_ID" ]]; then
  TELEGRAM_ON=true
elif [[ -n "$TELEGRAM_BOT_TOKEN$TELEGRAM_CHAT_ID" ]]; then
  info "AVISO: falta TELEGRAM_BOT_TOKEN o TELEGRAM_CHAT_ID; Telegram queda desactivado"
fi

# --- Binario -------------------------------------------------------------------
BINARY="${NETWATCH_BIN:-${CARGO_TARGET_DIR:-${PROJECT_ROOT}/target}/release/netwatch}"
if $BUILD; then
  info "Compilando (cargo build --locked --release)…"
  (cd "$PROJECT_ROOT" && cargo build --locked --release)
fi
[[ -x "$BINARY" ]] || die "no existe $BINARY (ejecuta sin --no-build)"

BASE_URL="http://127.0.0.1:${PORT}"
if curl -s -o /dev/null --max-time 1 "${BASE_URL}/health"; then
  die "ya hay un servicio en ${BASE_URL}; páralo o usa --port"
fi

# --- Configuración temporal ------------------------------------------------------
DEMO_DIR="$(mktemp -d "${TMPDIR:-/tmp}/netwatch-demo.XXXXXX")"
chmod 700 "$DEMO_DIR"
SERVER_PID=""
cleanup() {
  local code=$?
  if [[ -n "$SERVER_PID" ]] && kill -0 "$SERVER_PID" 2>/dev/null; then
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
  fi
  if $KEEP; then
    printf '\nDirectorio conservado: %s\n' "$DEMO_DIR"
  else
    rm -rf "$DEMO_DIR"
  fi
  exit "$code"
}
trap cleanup EXIT
trap 'exit 0' INT TERM

CONFIG="${DEMO_DIR}/config.yaml"
cp "${PROJECT_ROOT}/config.example.yaml" "$CONFIG"
# `sed -i` no es igual en GNU y en BSD (macOS)
edit() { "$@" "$CONFIG" >"$CONFIG.new" && mv -- "$CONFIG.new" "$CONFIG"; }
# El token no se escribe en el archivo: Netwatch expande ${NETWATCH_DEMO_TOKEN}.
edit awk -v role="$ROLE" '
  /^  tokens: \{\}/ {
    print "  tokens:"
    print "    \"${NETWATCH_DEMO_TOKEN}\":"
    print "      username: \"demo\""
    print "      role: \"" role "\""
    print "      permissions: [\"Read\", \"Write\"]"
    next
  }
  { print }'
if $TELEGRAM_ON; then
  edit sed '/^telegram:/,/^$/ s/^  enabled: false/  enabled: true/'
  if $FORWARD; then
    edit sed '/^telegram:/,/^$/ s/^  forward_alertmanager: false/  forward_alertmanager: true/'
  fi
fi

grep -q '"${NETWATCH_DEMO_TOKEN}":' "$CONFIG" || die "no se pudo configurar auth (¿cambió config.example.yaml?)"
if $TELEGRAM_ON; then
  sed -n '/^telegram:/,/^$/p' "$CONFIG" | grep '^  enabled: true' >/dev/null \
    || die "no se pudo activar telegram (¿cambió config.example.yaml?)"
fi

# --- Arranque ---------------------------------------------------------------------
LOG="${DEMO_DIR}/netwatch.log"
info "Arrancando Netwatch en ${BASE_URL} (log: ${LOG})"
(
  cd "$PROJECT_ROOT"   # rutas relativas (logs, datos) desde la raíz del repo
  export NETWATCH_DEMO_TOKEN="$WEB_TOKEN"
  export NETWATCH_LISTEN="127.0.0.1:${PORT}"
  export NETWATCH_STORAGE_PATH="${DEMO_DIR}/netwatch.sqlite"
  if $TELEGRAM_ON; then
    export TELEGRAM_BOT_TOKEN TELEGRAM_CHAT_ID
  else
    unset TELEGRAM_BOT_TOKEN TELEGRAM_CHAT_ID
  fi
  exec "$BINARY" --config "$CONFIG"
) >"$LOG" 2>&1 &
SERVER_PID=$!

for _ in $(seq 1 60); do
  if curl -s -f -o /dev/null --max-time 1 "${BASE_URL}/health"; then break; fi
  if ! kill -0 "$SERVER_PID" 2>/dev/null; then
    printf '\nEl servidor terminó al arrancar. Últimas líneas del log:\n' >&2
    tail -n 20 "$LOG" >&2
    exit 1
  fi
  sleep 0.5
done
curl -s -f -o /dev/null "${BASE_URL}/health" || die "el servidor no respondió en 30 s (log: ${LOG})"

api() {
  curl -s --max-time 15 -H "Authorization: Bearer ${WEB_TOKEN}" -H 'Content-Type: application/json' "$@"
}

STATUS="$(api "${BASE_URL}/api/v1/telegram/status")"
if [[ "$STATUS" != *'"configured"'* ]]; then
  die "la API no respondió como se esperaba: ${STATUS:0:200}"
fi

if $TEST_WEBHOOK; then
  info "Enviando alerta de prueba al webhook…"
  NOW="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  api -X POST "${BASE_URL}/api/v1/alerts/webhook" -d @- <<JSON
{"version":"4","status":"firing","receiver":"web-demo",
 "groupLabels":{"alertname":"NetwatchDemo"},"commonLabels":{"severity":"warning"},
 "alerts":[{"status":"firing","labels":{"alertname":"NetwatchDemo","instance":"web-demo"},
            "annotations":{"summary":"Alerta de prueba de scripts/web_demo.sh"},"startsAt":"${NOW}"}]}
JSON
  printf '\n'
fi

# --- Resumen ------------------------------------------------------------------------
printf '\n================ Netwatch listo ================\n'
printf ' Web:       %s/#telegram\n' "$BASE_URL"
if $TOKEN_GENERATED; then
  printf ' Token:     %s   (generado; cambia en cada arranque)\n' "$WEB_TOKEN"
else
  printf ' Token:     NETWATCH_WEB_TOKEN de %s (…%s)\n' "$ENV_FILE" "${WEB_TOKEN: -4}"
fi
printf ' Rol:       %s\n' "$ROLE"
if $TELEGRAM_ON; then
  if [[ "$STATUS" == *'"configured":true'* ]]; then
    printf ' Telegram:  configurado; reenvío de Alertmanager %s\n' "$($FORWARD && echo activado || echo desactivado)"
  else
    printf ' Telegram:  credenciales leídas pero la API dice no configurado (revisa el log)\n'
  fi
else
  printf ' Telegram:  desactivado (faltan TELEGRAM_BOT_TOKEN/TELEGRAM_CHAT_ID)\n'
fi
printf ' Webhook:   POST %s/api/v1/alerts/webhook (Bearer token)\n' "$BASE_URL"
printf ' Log:       tail -f %s\n' "$LOG"
printf ' Datos:     %s (%s al salir)\n' "$DEMO_DIR" "$($KEEP && echo se conserva || echo se borra)"
printf '================================================\n'
printf 'Pulsa Ctrl+C para parar.\n'

wait "$SERVER_PID"
