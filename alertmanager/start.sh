#!/bin/sh
# Starts Alertmanager in compose.yaml. Netwatch sends every message to Telegram but one: that it is down
# itself. With the credentials of the bot, this takes the "#telegram#" out of the lines of alertmanager.yml,
# and Alertmanager sends that one. Without them, or with NETWATCH_DOWN_TELEGRAM=false, nothing changes.
set -eu
umask 077

config=${ALERTMANAGER_CONFIG:-/etc/alertmanager/alertmanager.yml}
api=${TELEGRAM_API_BASE_URL:-https://api.telegram.org}

# What goes into the configuration: one line, and all of it as expected
is() { [ "$(printf '%s' "$1" | wc -l)" -eq 0 ] && printf '%s\n' "$1" | grep -Eq "^($2)\$"; }
off() { echo "Telegram will not tell when netwatch is down: $1" >&2; }

if [ "${NETWATCH_DOWN_TELEGRAM:-true}" = false ]; then
  off "NETWATCH_DOWN_TELEGRAM=false"
elif [ -z "${TELEGRAM_BOT_TOKEN:-}" ] || [ -z "${TELEGRAM_CHAT_ID:-}" ]; then
  off "TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID are not set"
elif ! is "$TELEGRAM_CHAT_ID" '-?[0-9]+'; then
  off "Alertmanager needs the number of the chat in TELEGRAM_CHAT_ID, not its name"
elif ! is "$api" 'https?://[A-Za-z0-9._:-]+(/[A-Za-z0-9._~/-]*)?'; then
  off "TELEGRAM_API_BASE_URL is not an address"
else
  # In memory (a tmpfs): the token stays out of the disk and of the backups
  work=$(mktemp -d)
  printf '%s' "$TELEGRAM_BOT_TOKEN" >"$work/telegram_token"
  sed -e 's/^\( *\)#telegram# /\1/' \
    -e "s|\${TELEGRAM_API_BASE_URL}|${api%/}|" \
    -e "s|\${TELEGRAM_CHAT_ID}|$TELEGRAM_CHAT_ID|" \
    -e "s|\${TELEGRAM_TOKEN_FILE}|$work/telegram_token|" \
    "$config" >"$work/alertmanager.yml"
  config=$work/alertmanager.yml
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
