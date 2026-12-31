#!/bin/sh
# Starts Alertmanager in compose.yaml, with what .env has for it, which alertmanager.yml cannot read:
#   - the token that netwatch asks for, to take its alerts: the "#netwatch#" lines
#   - the credentials of the bot, to tell by Telegram the only thing that netwatch cannot tell, that it
#     is down: the "#telegram#" lines
# Without the ones or the others, or with NETWATCH_DOWN_TELEGRAM=false, those lines stay as they are.
set -eu
umask 077

config=${ALERTMANAGER_CONFIG:-/etc/alertmanager/alertmanager.yml}
api=${TELEGRAM_API_BASE_URL:-https://api.telegram.org}

# What goes into the configuration: one line, and all of it as expected
is() { [ "$(printf '%s' "$1" | wc -l)" -eq 0 ] && printf '%s\n' "$1" | grep -Eq "^($2)\$"; }
off() { echo "Telegram will not tell when netwatch is down: $1" >&2; }
# The secrets go to files in memory (a tmpfs), so neither the volume nor the backups have them
work=$(mktemp -d)
# Takes the mark out of its lines, and does what the rest of the arguments say, in a copy
fill() {
  mark=$1
  shift
  sed -e "s/^\\( *\\)#$mark# /\\1/" "$@" "$config" >"$work/$mark.yml"
  config=$work/$mark.yml
}

token=${NETWATCH_ALERTMANAGER_TOKEN:-}
if [ -z "$token" ]; then
  echo "NETWATCH_ALERTMANAGER_TOKEN is not set: netwatch takes the alerts only if its webhook is public" >&2
elif ! is "$token" '[A-Za-z0-9._~+/=-]+'; then
  echo "NETWATCH_ALERTMANAGER_TOKEN is not a token: netwatch takes the alerts only if its webhook is public" >&2
else
  printf '%s' "$token" >"$work/netwatch_token"
  fill netwatch -e "s|\${NETWATCH_TOKEN_FILE}|$work/netwatch_token|"
fi

if [ "${NETWATCH_DOWN_TELEGRAM:-true}" = false ]; then
  off "NETWATCH_DOWN_TELEGRAM=false"
elif [ -z "${TELEGRAM_BOT_TOKEN:-}" ] || [ -z "${TELEGRAM_CHAT_ID:-}" ]; then
  off "TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID are not set"
elif ! is "$TELEGRAM_CHAT_ID" '-?[0-9]+'; then
  off "Alertmanager needs the number of the chat in TELEGRAM_CHAT_ID, not its name"
elif ! is "$api" 'https?://[A-Za-z0-9._:-]+(/[A-Za-z0-9._~/-]*)?'; then
  off "TELEGRAM_API_BASE_URL is not an address"
else
  printf '%s' "$TELEGRAM_BOT_TOKEN" >"$work/telegram_token"
  fill telegram \
    -e "s|\${TELEGRAM_API_BASE_URL}|${api%/}|" \
    -e "s|\${TELEGRAM_CHAT_ID}|$TELEGRAM_CHAT_ID|" \
    -e "s|\${TELEGRAM_TOKEN_FILE}|$work/telegram_token|"
  # When Telegram does not answer, Alertmanager logs the address it asked for, and the token is in it.
  # Line by line: a filter that waits to have more of them would keep the log to itself
  mkfifo "$work/log"
  awk '{ gsub("/bot[^/]*/", "/bot***/"); print; fflush() }' <"$work/log" >&2 &
  filter=$!
  alertmanager --config.file="$config" "$@" >"$work/log" 2>&1 &
  alertmanager=$!
  # When this script ends so does the container, and with it the filter. The last thing that
  # Alertmanager says is why it ends: the script waits until that is out, and passes on what
  # `docker stop` and a reload ask for
  trap 'kill -TERM "$alertmanager" 2>/dev/null || :' TERM INT
  trap 'kill -HUP "$alertmanager" 2>/dev/null || :' HUP
  code=0
  wait "$alertmanager" || code=$?
  # A signal interrupts each wait
  while kill -0 "$alertmanager" 2>/dev/null; do
    code=0
    wait "$alertmanager" || code=$?
  done
  while kill -0 "$filter" 2>/dev/null; do
    wait "$filter" || :
  done
  exit "$code"
fi
exec alertmanager --config.file="$config" "$@"
