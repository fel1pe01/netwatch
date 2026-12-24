#!/usr/bin/env bash
# scripts/backup.sh — Backup consistente (online) de la base SQLite de netwatch.
#
# Genera <out>/netwatch-<UTC>.tar.gz con:
#   netwatch.sqlite   copia consistente (API de backup de SQLite; seguro con el servidor en marcha)
#   MANIFEST.json     sha256 de la copia, versión de esquema y filas por tabla
#
# Con --passphrase-file sale cifrado: netwatch-<UTC>.tar.gz.gpg.
#
# NO incluye config.yaml ni .env (contienen tokens). Prometheus/Grafana/Kafka
# no se respaldan aquí: ver docs/OPERATIONS.md.
set -euo pipefail
# shellcheck source=scripts/backup_crypto.sh
. "$(dirname "${BASH_SOURCE[0]}")/backup_crypto.sh"

usage() {
  cat <<'EOF'
Uso: scripts/backup.sh [opciones]

  --db <ruta>     Base SQLite origen (por defecto $NETWATCH_STORAGE_PATH o netwatch.sqlite)
  --out <dir>     Directorio de salida (por defecto backups/)
  --keep <N>      Conserva solo los N backups más recientes en <dir> (0 = sin límite; por defecto 0)
  --passphrase-file <ruta>
                  Cifra el archivo con GnuPG (AES-256) y la frase de la primera línea de
                  <ruta> (por defecto $BACKUP_PASSPHRASE_FILE; sin ella no se cifra)
  -h, --help      Esta ayuda

Salida: imprime la ruta del archivo creado. Código 0 = correcto.
EOF
}

DB="${NETWATCH_STORAGE_PATH:-netwatch.sqlite}"
OUT="backups"
KEEP=0
PASSPHRASE_FILE="${BACKUP_PASSPHRASE_FILE:-}"
while [ $# -gt 0 ]; do
  case "$1" in
    --db)   DB="${2:?falta valor para --db}"; shift 2 ;;
    --out)  OUT="${2:?falta valor para --out}"; shift 2 ;;
    --keep) KEEP="${2:?falta valor para --keep}"; shift 2 ;;
    --passphrase-file) PASSPHRASE_FILE="${2:?falta valor para --passphrase-file}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Opción desconocida: $1" >&2; usage >&2; exit 2 ;;
  esac
done

case "$KEEP" in ''|*[!0-9]*) echo "--keep debe ser un entero >= 0" >&2; exit 2 ;; esac
[ -f "$DB" ] || { echo "No existe la base de datos: $DB" >&2; exit 1; }
command -v python3 >/dev/null || { echo "Se requiere python3" >&2; exit 1; }
command -v sha256sum >/dev/null || { echo "Se requiere sha256sum" >&2; exit 1; }
[ -z "$PASSPHRASE_FILE" ] || check_passphrase_file "$PASSPHRASE_FILE"

mkdir -p "$OUT"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
WORK="$(mktemp -d)"
ARCHIVE="$OUT/netwatch-$STAMP.tar.gz"
[ -z "$PASSPHRASE_FILE" ] || ARCHIVE="$ARCHIVE.gpg"
trap 'rm -rf "$WORK" "$ARCHIVE.part"' EXIT

# Copia consistente + verificación de integridad + manifiesto.
python3 - "$DB" "$WORK" <<'PY'
import hashlib, json, os, sqlite3, sys
src_path, work = sys.argv[1], sys.argv[2]
dst_path = os.path.join(work, "netwatch.sqlite")
src = sqlite3.connect(f"file:{src_path}?mode=ro", uri=True, timeout=30)
dst = sqlite3.connect(dst_path)
src.backup(dst)
src.close()
check = dst.execute("PRAGMA integrity_check").fetchone()[0]
if check != "ok":
    sys.exit(f"integrity_check falló en la copia: {check}")
tables = [r[0] for r in dst.execute(
    "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")]
rows = {t: dst.execute(f'SELECT COUNT(*) FROM "{t}"').fetchone()[0] for t in tables}
try:
    migrations = dst.execute("SELECT COUNT(*) FROM _sqlx_migrations").fetchone()[0]
except sqlite3.Error:
    migrations = None
dst.close()
sha = hashlib.sha256(open(dst_path, "rb").read()).hexdigest()
manifest = {
    "format": 1,
    "created_at_utc": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat(),
    "source": os.path.basename(src_path),
    "sqlite_sha256": sha,
    "applied_migrations": migrations,
    "row_counts": rows,
}
json.dump(manifest, open(os.path.join(work, "MANIFEST.json"), "w"), indent=2)
PY

# Con su nombre definitivo solo hay archivos completos, y sin cifrar no se escribe nada en $OUT
umask 077
pack() { tar -C "$WORK" -czf - netwatch.sqlite MANIFEST.json; }
if [ -n "$PASSPHRASE_FILE" ]; then
  pack | encrypt "$PASSPHRASE_FILE" >"$ARCHIVE.part"
else
  pack >"$ARCHIVE.part"
fi
mv -- "$ARCHIVE.part" "$ARCHIVE"

if [ "$KEEP" -gt 0 ]; then
  # Los nombres llevan marca UTC, así que el orden lexicográfico es cronológico.
  find "$OUT" -maxdepth 1 -type f \( -name 'netwatch-*.tar.gz' -o -name 'netwatch-*.tar.gz.gpg' \) \
    | sort -r | tail -n +"$((KEEP + 1))" | while IFS= read -r old; do
    rm -f -- "$old"
  done
fi

echo "$ARCHIVE"
