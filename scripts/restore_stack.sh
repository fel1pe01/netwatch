#!/usr/bin/env bash
# scripts/restore_stack.sh — Restaura en un stack de Docker Compose un backup de
# scripts/backup_stack.sh (objetivo 16).
#
# Verifica antes de tocar nada (sha256 de cada archivo contra MANIFEST.json, y la
# copia de SQLite con scripts/restore.sh). Después, por componente: para el
# contenedor, sustituye el contenido de su volumen, conserva el propietario del
# volumen y lo arranca. Los silencios de Alertmanager que no han vencido se vuelven
# a crear (con ids nuevos). El stack tiene que existir
# (`docker compose --profile full up -d`, aunque sea con volúmenes vacíos).
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck source=scripts/backup_crypto.sh
. scripts/backup_crypto.sh

usage() {
  cat <<'EOF'
Uso: scripts/restore_stack.sh <stack-UTC | stack-UTC.tar.gpg> --force [opciones]

  --project <nombre>  Proyecto de Compose (por defecto $COMPOSE_PROJECT_NAME o "netwatch")
  --force             Obligatorio: sustituye los datos actuales del stack
  --passphrase-file <ruta>
                      Frase con la que se cifró un .tar.gpg (por defecto $BACKUP_PASSPHRASE_FILE)
  -h, --help          Esta ayuda

Variables: HELPER_IMAGE (imagen con sh y tar para escribir los volúmenes; alpine:latest).
Código 0 = restaurado y con todos los servicios respondiendo.
EOF
}

PROJECT="${COMPOSE_PROJECT_NAME:-netwatch}"
FROM=""
FORCE=0
PASSPHRASE_FILE="${BACKUP_PASSPHRASE_FILE:-}"
HELPER="${HELPER_IMAGE:-alpine:latest}"
while [ $# -gt 0 ]; do
  case "$1" in
    --project) PROJECT="${2:?falta valor para --project}"; shift 2 ;;
    --force) FORCE=1; shift ;;
    --passphrase-file) PASSPHRASE_FILE="${2:?falta valor para --passphrase-file}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    -*) echo "Opción desconocida: $1" >&2; usage >&2; exit 2 ;;
    *) [ -z "$FROM" ] || { echo "Solo se admite un backup" >&2; exit 2; }; FROM="$1"; shift ;;
  esac
done
[ -n "$FROM" ] || { usage >&2; exit 2; }
[ "$FORCE" -eq 1 ] || { echo "Sin --force no se sustituye nada" >&2; exit 2; }
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
case "$FROM" in
  *.gpg)
    [ -n "$PASSPHRASE_FILE" ] || { echo "El backup está cifrado: falta --passphrase-file" >&2; exit 1; }
    check_passphrase_file "$PASSPHRASE_FILE"
    decrypt "$PASSPHRASE_FILE" "$FROM" "$WORK/stack.tar"
    mkdir "$WORK/stack"
    tar -xf "$WORK/stack.tar" -C "$WORK/stack" --no-same-owner --strip-components=1
    rm -f "$WORK/stack.tar"
    FROM="$WORK/stack" ;;
esac
[ -f "$FROM/MANIFEST.json" ] || { echo "No es un backup de stack (falta MANIFEST.json): $FROM" >&2; exit 1; }
FROM="$(cd "$FROM" && pwd)"

# manifest <componente> <campo>: valor del manifiesto, vacío si no existe
manifest() {
  python3 -I -c '
import json, sys
c = json.load(open(sys.argv[1]))["components"].get(sys.argv[2], {})
print(c.get(sys.argv[3], ""))' "$FROM/MANIFEST.json" "$1" "$2"
}
container() {
  docker ps -aq --filter "label=com.docker.compose.project=$PROJECT" \
    --filter "label=com.docker.compose.service=$1" | head -n1
}
volume() {
  docker inspect -f "{{range .Mounts}}{{if eq .Destination \"$2\"}}{{.Name}}{{end}}{{end}}" "$1"
}
# replace <volumen> <comando>: vacía el volumen (/vol), ejecuta el comando con el backup
# en /backup y devuelve el contenido al propietario que tenía la raíz del volumen
replace() {
  docker run --rm -v "$1:/vol" -v "$FROM:/backup:ro" -v "$WORK:/work:ro" "$HELPER" sh -c "
    set -e
    owner=\$(stat -c %u:%g /vol)
    find /vol -mindepth 1 -delete
    $2
    chown -R \"\$owner\" /vol"
}

# 1. Verificación completa antes de tocar el stack
for name in netwatch prometheus grafana alertmanager; do
  file=$(manifest "$name" file)
  [ -n "$file" ] || continue
  expected=$(manifest "$name" sha256)
  actual=$(python3 -I -c '
import hashlib, sys
print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' "$FROM/$file")
  [ "$expected" = "$actual" ] || { echo "sha256 no coincide para $file" >&2; exit 1; }
done
echo "ok: sha256 de todos los archivos" >&2
nw_file=$(manifest netwatch file)
[ -n "$nw_file" ] || { echo "El backup no contiene netwatch" >&2; exit 1; }
scripts/restore.sh "$FROM/$nw_file" --db "$WORK/netwatch.sqlite" --force --no-keep-old >&2
chmod a+r "$WORK/netwatch.sqlite"

NW=$(container netwatch)
[ -n "$NW" ] || { echo "No hay un contenedor netwatch en el proyecto $PROJECT (docker compose --profile full up -d primero)" >&2; exit 1; }

# 2. netwatch
vol=$(volume "$NW" /data)
docker stop "$NW" >/dev/null
replace "$vol" "cp /work/netwatch.sqlite /vol/netwatch.sqlite"
docker start "$NW" >/dev/null
echo "ok: netwatch restaurado" >&2

# 3. Prometheus: la TSDB pasa a ser el snapshot (bloques; el WAL empieza vacío)
PROM=$(container prometheus)
prom_file=$(manifest prometheus file)
if [ -n "$prom_file" ] && [ -n "$PROM" ]; then
  vol=$(volume "$PROM" /prometheus)
  docker stop "$PROM" >/dev/null
  replace "$vol" "tar -xzf /backup/$prom_file -C /vol"
  docker start "$PROM" >/dev/null
  echo "ok: Prometheus restaurado" >&2
fi

# 4. Grafana
GRAF=$(container grafana)
graf_file=$(manifest grafana file)
if [ -n "$graf_file" ] && [ -n "$GRAF" ]; then
  vol=$(volume "$GRAF" /var/lib/grafana)
  docker stop "$GRAF" >/dev/null
  replace "$vol" "tar -xzf /backup/$graf_file -C /vol"
  docker start "$GRAF" >/dev/null
  echo "ok: Grafana restaurado" >&2
fi

# 5. Espera a que todo responda
ready() { # ready <contenedor> <url>
  for _ in $(seq 1 60); do
    docker exec "$1" wget -qO- "$2" >/dev/null 2>&1 && return 0
    sleep 2
  done
  return 1
}
ready "$NW" http://localhost:8080/health || { echo "netwatch no responde tras restaurar" >&2; exit 1; }
[ -z "$PROM" ] || ready "$PROM" http://localhost:9090/-/ready || { echo "Prometheus no está listo" >&2; exit 1; }
if [ -n "$GRAF" ]; then
  for _ in $(seq 1 60); do
    docker exec "$GRAF" wget -qO- http://localhost:3000/api/health >/dev/null 2>&1 && break
    sleep 2
  done
fi

# 6. Alertmanager: vuelve a crear los silencios que no han vencido
AM=$(container alertmanager)
am_file=$(manifest alertmanager file)
if [ -n "$am_file" ] && [ -n "$AM" ]; then
  ready "$AM" http://localhost:9093/-/ready || { echo "Alertmanager no está listo" >&2; exit 1; }
  python3 -I - "$FROM/$am_file" "$WORK" <<'PY'
import datetime, json, os, sys
silences, work = json.load(open(sys.argv[1])), sys.argv[2]
now = datetime.datetime.now(datetime.timezone.utc)
for i, s in enumerate(silences):
    ends = datetime.datetime.fromisoformat(s["endsAt"].replace("Z", "+00:00"))
    if ends <= now:
        continue
    body = {k: s[k] for k in ("matchers", "startsAt", "endsAt", "createdBy", "comment")}
    with open(os.path.join(work, f"silence-{i}.json"), "w") as f:
        json.dump(body, f)
PY
  created=0
  for body in "$WORK"/silence-*.json; do
    [ -e "$body" ] || continue
    docker exec -i "$AM" sh -c 'cat >/tmp/silence.json && wget -qO- --header "Content-Type: application/json" --post-file /tmp/silence.json http://localhost:9093/api/v2/silences && rm -f /tmp/silence.json' <"$body" >/dev/null
    created=$((created + 1))
  done
  echo "ok: Alertmanager: $created silencio(s) recreados" >&2
fi
echo "Restauración del stack: OK"
