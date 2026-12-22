#!/usr/bin/env bash
# scripts/backup_restore_drill.sh — Simulacro automático de backup y restauración.
#
# Crea una base con el esquema real (migrations/*.sql) y datos, la respalda mientras
# hay un escritor activo, restaura en otra ruta y comprueba: filas idénticas, rechazo
# de archivos manipulados, negativa a sobrescribir sin --force y retención (--keep).
# No necesita el binario de netwatch ni Docker; sí python3 y sha256sum.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }
ok()   { echo "ok: $*"; }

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
printf 'x' | dd of="$TMP/tamper/netwatch.sqlite" bs=1 seek=100 conv=notrunc status=none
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
[ "$count" = "2" ] || fail "retención: esperados 2 backups, hay $count"
ok "retención --keep 2"

echo "Simulacro de backup/restore: OK"
