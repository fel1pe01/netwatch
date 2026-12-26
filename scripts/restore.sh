#!/usr/bin/env bash
# scripts/restore.sh — Restaura la base SQLite de netwatch desde un archivo de scripts/backup.sh.
#
# Verifica antes de tocar nada: sha256 del contenido, PRAGMA integrity_check y
# recuento de filas contra MANIFEST.json. Si ya existe una base en destino, la
# conserva como <destino>.pre-restore-<UTC> (salvo --no-keep-old).
set -euo pipefail
# shellcheck source=scripts/backup_crypto.sh
. "$(dirname "${BASH_SOURCE[0]}")/backup_crypto.sh"

usage() {
  cat <<'EOF'
Uso: scripts/restore.sh <archivo.tar.gz | archivo.tar.gz.gpg> [opciones]

  --db <ruta>     Base SQLite destino (por defecto $NETWATCH_STORAGE_PATH o netwatch.sqlite)
  --force         Sobrescribe el destino si existe (sin --force se niega)
  --no-keep-old   No conserva la base anterior (solo con --force)
  --passphrase-file <ruta>
                  Frase con la que se cifró un .gpg (por defecto $BACKUP_PASSPHRASE_FILE)
  -h, --help      Esta ayuda

Detén netwatch antes de restaurar. Código 0 = restauración verificada.
EOF
}

ARCHIVE=""
DB="${NETWATCH_STORAGE_PATH:-netwatch.sqlite}"
FORCE=0
KEEP_OLD=1
PASSPHRASE_FILE="${BACKUP_PASSPHRASE_FILE:-}"
while [ $# -gt 0 ]; do
  case "$1" in
    --db) DB="${2:?falta valor para --db}"; shift 2 ;;
    --force) FORCE=1; shift ;;
    --no-keep-old) KEEP_OLD=0; shift ;;
    --passphrase-file) PASSPHRASE_FILE="${2:?falta valor para --passphrase-file}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    -*) echo "Opción desconocida: $1" >&2; usage >&2; exit 2 ;;
    *) [ -z "$ARCHIVE" ] || { echo "Solo se admite un archivo" >&2; exit 2; }; ARCHIVE="$1"; shift ;;
  esac
done

[ -n "$ARCHIVE" ] || { usage >&2; exit 2; }
[ -f "$ARCHIVE" ] || { echo "No existe el archivo: $ARCHIVE" >&2; exit 1; }
command -v python3 >/dev/null || { echo "Se requiere python3" >&2; exit 1; }

if [ -e "$DB" ] && [ "$FORCE" -ne 1 ]; then
  echo "El destino ya existe: $DB (usa --force para sobrescribir)" >&2
  exit 1
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

case "$ARCHIVE" in
  *.gpg)
    [ -n "$PASSPHRASE_FILE" ] || { echo "El backup está cifrado: falta --passphrase-file" >&2; exit 1; }
    check_passphrase_file "$PASSPHRASE_FILE"
    decrypt "$PASSPHRASE_FILE" "$ARCHIVE" "$WORK/archive.tar.gz"
    ARCHIVE="$WORK/archive.tar.gz" ;;
esac

# Solo se extraen los dos ficheros esperados (sin rutas ni enlaces del archivo).
tar -xzf "$ARCHIVE" -C "$WORK" --no-same-owner netwatch.sqlite MANIFEST.json

python3 - "$WORK" <<'PY'
import hashlib, json, os, sqlite3, sys
work = sys.argv[1]
db = os.path.join(work, "netwatch.sqlite")
m = json.load(open(os.path.join(work, "MANIFEST.json")))
sha = hashlib.sha256(open(db, "rb").read()).hexdigest()
if sha != m["sqlite_sha256"]:
    sys.exit("sha256 no coincide: el backup está corrupto o manipulado")
con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
check = con.execute("PRAGMA integrity_check").fetchone()[0]
if check != "ok":
    sys.exit(f"integrity_check falló: {check}")
for table, expected in m["row_counts"].items():
    got = con.execute(f'SELECT COUNT(*) FROM "{table}"').fetchone()[0]
    if got != expected:
        sys.exit(f"filas distintas en {table}: manifiesto={expected} real={got}")
print(f"Verificado: {len(m['row_counts'])} tablas, {sum(m['row_counts'].values())} filas")
PY

mkdir -p "$(dirname "$DB")"
if [ -e "$DB" ] && [ "$KEEP_OLD" -eq 1 ]; then
  OLD="$DB.pre-restore-$(date -u +%Y%m%dT%H%M%SZ)"
  mv -- "$DB" "$OLD"
  for ext in -wal -shm; do [ ! -e "$DB$ext" ] || mv -- "$DB$ext" "$OLD$ext"; done
  echo "Base anterior conservada en: $OLD"
fi
# Elimina restos WAL/SHM de la base anterior: no corresponden a la restaurada.
rm -f -- "$DB" "$DB-wal" "$DB-shm"
(umask 077; cp -- "$WORK/netwatch.sqlite" "$DB")
echo "Restaurado en: $DB"
