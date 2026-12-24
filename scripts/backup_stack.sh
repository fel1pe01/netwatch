#!/usr/bin/env bash
# scripts/backup_stack.sh — Backup del stack de Docker Compose (objetivo 16).
#
# Crea <out>/stack-<UTC>/ con:
#   netwatch-<UTC>.tar.gz      SQLite de netwatch (formato de scripts/backup.sh: copia
#                              verificada + MANIFEST con sha256 y filas por tabla)
#   prometheus.tar.gz          snapshot de la TSDB (API de administración de Prometheus,
#                              --web.enable-admin-api, que compose.yaml ya activa)
#   grafana.tar.gz             /var/lib/grafana (grafana.db: usuarios, preferencias,
#                              anotaciones, dashboards no provisionados)
#   alertmanager-silences.json silencios activos o pendientes (API v2)
#   MANIFEST.json              sha256 de cada archivo y metadatos
#
# Con --passphrase-file todo eso va en un solo archivo cifrado, <out>/stack-<UTC>.tar.gpg, y
# en <out> no se escribe nada sin cifrar. Hasta que está completo se llama <nombre>.part.
#
# netwatch y Grafana se pausan unos instantes (docker pause) para copiar sus SQLite
# sin escrituras a medias; Prometheus no se para (el snapshot es atómico). No copia
# config.yaml, .env ni los ficheros de provisión (están en el repositorio).
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck source=scripts/backup_crypto.sh
. scripts/backup_crypto.sh

usage() {
  cat <<'EOF'
Uso: scripts/backup_stack.sh [opciones]

  --project <nombre>  Proyecto de Compose (por defecto $COMPOSE_PROJECT_NAME o "netwatch")
  --out <dir>         Directorio de salida (por defecto backups/)
  --keep <N>          Conserva solo los N backups de stack más recientes (0 = todos; por defecto 0)
  --passphrase-file <ruta>
                      Cifra el backup con GnuPG (AES-256) y la frase de la primera línea de
                      <ruta> (por defecto $BACKUP_PASSPHRASE_FILE; sin ella no se cifra)
  -h, --help          Esta ayuda

Variables: HELPER_IMAGE (imagen con sh y tar para leer los volúmenes; alpine:latest).
Salida: imprime el directorio o el archivo creado. Código 0 = todo copiado y verificado.
EOF
}

PROJECT="${COMPOSE_PROJECT_NAME:-netwatch}"
OUT="backups"
KEEP=0
PASSPHRASE_FILE="${BACKUP_PASSPHRASE_FILE:-}"
HELPER="${HELPER_IMAGE:-alpine:latest}"
while [ $# -gt 0 ]; do
  case "$1" in
    --project) PROJECT="${2:?falta valor para --project}"; shift 2 ;;
    --out) OUT="${2:?falta valor para --out}"; shift 2 ;;
    --keep) KEEP="${2:?falta valor para --keep}"; shift 2 ;;
    --passphrase-file) PASSPHRASE_FILE="${2:?falta valor para --passphrase-file}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Opción desconocida: $1" >&2; usage >&2; exit 2 ;;
  esac
done
case "$KEEP" in ''|*[!0-9]*) echo "--keep debe ser un entero >= 0" >&2; exit 2 ;; esac
for tool in docker python3 sha256sum; do
  command -v "$tool" >/dev/null || { echo "Se requiere $tool" >&2; exit 1; }
done
[ -z "$PASSPHRASE_FILE" ] || check_passphrase_file "$PASSPHRASE_FILE"

# container <servicio>: id del contenedor en marcha del servicio, o vacío
container() {
  docker ps -q --filter "label=com.docker.compose.project=$PROJECT" \
    --filter "label=com.docker.compose.service=$1" | head -n1
}
# volume <contenedor> <ruta>: volumen montado en esa ruta
volume() {
  docker inspect -f "{{range .Mounts}}{{if eq .Destination \"$2\"}}{{.Name}}{{end}}{{end}}" "$1"
}
# helper <volumen> <comando>: ejecuta el comando con el volumen en /vol (solo lectura)
# y el directorio del backup en /out
helper() {
  docker run --rm -v "$1:/vol:ro" -v "$DEST:/out" "$HELPER" sh -c "$2"
}

NW=$(container netwatch)
[ -n "$NW" ] || { echo "No hay un contenedor netwatch en marcha en el proyecto $PROJECT" >&2; exit 1; }

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
RESULT="$OUT/stack-$STAMP"
WORK="$(mktemp -d)"
if [ -n "$PASSPHRASE_FILE" ]; then
  DEST="$WORK/stack-$STAMP"
  RESULT="$RESULT.tar.gpg"
else
  DEST="$RESULT.part"
fi
# Los archivos los escribe un contenedor, que no hereda la umask
mkdir -m 700 "$DEST"
PAUSED=""
cleanup() {
  [ -n "$PAUSED" ] && docker unpause "$PAUSED" >/dev/null 2>&1 || true
  rm -rf "$WORK" "$RESULT.part"
}
trap cleanup EXIT
OWNER="$(id -u):$(id -g)"
declare -A META=()

# --- netwatch: copia con el contenedor en pausa y verificación con scripts/backup.sh
vol=$(volume "$NW" /data)
[ -n "$vol" ] || { echo "netwatch no tiene un volumen en /data" >&2; exit 1; }
PAUSED=$NW
docker pause "$NW" >/dev/null
# La base y su WAL, tal como están en disco (equivale a un corte de luz, que SQLite
# recupera); el -shm no hace falta, SQLite lo reconstruye a partir del WAL
docker run --rm -v "$vol:/vol:ro" -v "$WORK:/out" "$HELPER" sh -c "
  set -e
  [ -f /vol/netwatch.sqlite ] || { echo 'No existe /data/netwatch.sqlite en el volumen' >&2; exit 1; }
  cp /vol/netwatch.sqlite /out/
  [ ! -f /vol/netwatch.sqlite-wal ] || cp /vol/netwatch.sqlite-wal /out/
  chown $OWNER /out/netwatch.sqlite*"
docker unpause "$NW" >/dev/null
PAUSED=""
archive=$(BACKUP_PASSPHRASE_FILE="" scripts/backup.sh --db "$WORK/netwatch.sqlite" --out "$DEST" | tail -n1)
META[netwatch]=$(basename "$archive")
echo "ok: netwatch -> ${META[netwatch]}" >&2

# --- Prometheus: snapshot por la API de administración (no para el servicio)
PROM=$(container prometheus)
if [ -n "$PROM" ]; then
  answer=$(docker exec "$PROM" wget -qO- --post-data='' http://localhost:9090/api/v1/admin/tsdb/snapshot) \
    || { echo "Prometheus rechazó el snapshot (¿falta --web.enable-admin-api?)" >&2; exit 1; }
  snap=$(python3 -I -c 'import json,sys; print(json.load(sys.stdin)["data"]["name"])' <<<"$answer")
  case "$snap" in ''|*/*|*..*) echo "Nombre de snapshot inesperado: $snap" >&2; exit 1 ;; esac
  vol=$(volume "$PROM" /prometheus)
  helper "$vol" "tar -C /vol/snapshots/$snap -czf /out/prometheus.tar.gz . && chown $OWNER /out/prometheus.tar.gz"
  # El snapshot ocupa disco dentro del volumen: se borra una vez copiado
  docker run --rm -v "$vol:/vol" "$HELPER" rm -rf "/vol/snapshots/$snap"
  META[prometheus]="prometheus.tar.gz"
  META[prometheus_snapshot]="$snap"
  echo "ok: Prometheus -> prometheus.tar.gz (snapshot $snap)" >&2
else
  echo "aviso: sin Prometheus en el proyecto $PROJECT (perfil observability apagado)" >&2
fi

# --- Grafana: copia de /var/lib/grafana en pausa
GRAF=$(container grafana)
if [ -n "$GRAF" ]; then
  vol=$(volume "$GRAF" /var/lib/grafana)
  PAUSED=$GRAF
  docker pause "$GRAF" >/dev/null
  helper "$vol" "tar -C /vol -czf /out/grafana.tar.gz . && chown $OWNER /out/grafana.tar.gz"
  docker unpause "$GRAF" >/dev/null
  PAUSED=""
  META[grafana]="grafana.tar.gz"
  echo "ok: Grafana -> grafana.tar.gz" >&2
else
  echo "aviso: sin Grafana en el proyecto $PROJECT" >&2
fi

# --- Alertmanager: silencios por la API (el disco solo se escribe cada 15 min)
AM=$(container alertmanager)
if [ -n "$AM" ]; then
  docker exec "$AM" wget -qO- http://localhost:9093/api/v2/silences \
    | python3 -I -c '
import json, sys
silences = [s for s in json.load(sys.stdin) if s["status"]["state"] in ("active", "pending")]
json.dump(silences, sys.stdout, indent=2)
' >"$DEST/alertmanager-silences.json"
  META[alertmanager]="alertmanager-silences.json"
  echo "ok: Alertmanager -> alertmanager-silences.json" >&2
else
  echo "aviso: sin Alertmanager en el proyecto $PROJECT" >&2
fi

# --- Manifiesto con sha256 de todo lo copiado
args=()
for key in "${!META[@]}"; do args+=("$key=${META[$key]}"); done
python3 -I - "$DEST" "$PROJECT" "$STAMP" "${args[@]}" <<'PY'
import hashlib, json, os, sys
dest, project, stamp, *pairs = sys.argv[1:]
meta = dict(p.split("=", 1) for p in pairs)
def sha(name):
    h = hashlib.sha256()
    with open(os.path.join(dest, name), "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()
components = {}
for name in ("netwatch", "prometheus", "grafana", "alertmanager"):
    if name in meta:
        entry = {"file": meta[name], "sha256": sha(meta[name]),
                 "bytes": os.path.getsize(os.path.join(dest, meta[name]))}
        if name == "prometheus":
            entry["snapshot"] = meta.get("prometheus_snapshot")
        if name == "alertmanager":
            with open(os.path.join(dest, meta[name])) as f:
                entry["silences"] = len(json.load(f))
        components[name] = entry
manifest = {"format": "netwatch-stack-backup/1", "created_at": stamp,
            "project": project, "components": components}
with open(os.path.join(dest, "MANIFEST.json"), "w") as f:
    json.dump(manifest, f, indent=2)
PY

if [ -n "$PASSPHRASE_FILE" ]; then
  (umask 077; tar -C "$WORK" -cf - "stack-$STAMP" | encrypt "$PASSPHRASE_FILE" >"$RESULT.part")
  echo "ok: cifrado -> $(basename "$RESULT")" >&2
fi
mv -- "$RESULT.part" "$RESULT"

if [ "$KEEP" -gt 0 ]; then
  find "$OUT" -maxdepth 1 \( -type d -name 'stack-*Z' -o -type f -name 'stack-*Z.tar.gpg' \) \
    | sort -r | tail -n +"$((KEEP + 1))" | while IFS= read -r old; do
    rm -rf -- "$old"
  done
fi
echo "$RESULT"
