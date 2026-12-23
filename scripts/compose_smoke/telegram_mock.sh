#!/bin/sh
# Mock of the Telegram Bot API for scripts/compose_smoke.sh, run by busybox nc once
# per connection (`nc -lk -p 8081 -e telegram_mock.sh`; stdin/stdout are the socket).
#   POST /bot<token>/sendMessage  records the JSON body in /tmp/messages.jsonl
#   GET  /messages                returns the recorded bodies, one per line
# Nothing here talks to the real Telegram.
read -r method path _
len=0
while read -r line; do
  line=$(printf '%s' "$line" | tr -d '\r')
  [ -z "$line" ] && break
  case "$line" in
    [Cc]ontent-[Ll]ength:*) len=$(printf '%s' "${line#*:}" | tr -dc '0-9') ;;
  esac
done
body=""
[ "${len:-0}" -gt 0 ] && body=$(head -c "$len")
reply() {
  size=$(printf '%s' "$2" | wc -c)
  printf 'HTTP/1.1 %s\r\nContent-Type: application/json\r\nContent-Length: %s\r\nConnection: close\r\n\r\n%s' \
    "$1" "$size" "$2"
}
case "$method $path" in
  "POST /bot"*"/sendMessage")
    printf '%s\n' "$body" >>/tmp/messages.jsonl
    reply "200 OK" '{"ok":true,"result":{"message_id":1,"date":0,"chat":{"id":1,"type":"private"}}}'
    ;;
  "GET /messages")
    reply "200 OK" "$(cat /tmp/messages.jsonl 2>/dev/null)"
    ;;
  *)
    reply "404 Not Found" '{"ok":false,"error_code":404,"description":"Not Found"}'
    ;;
esac
