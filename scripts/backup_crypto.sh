#!/usr/bin/env bash
# scripts/backup_crypto.sh — Cifrado de los backups con GnuPG: AES-256 con la frase de paso
# de un archivo, que no aparece en los argumentos ni en el entorno. Y lo que en esos scripts
# cambia con el sistema. No se ejecuta: lo cargan backup.sh, restore.sh, backup_stack.sh y
# restore_stack.sh.

# En Windows (Git Bash) los permisos que se ven no son los que hay, y python3 puede ser un
# enlace a la tienda de Microsoft que no es Python
WINDOWS=0
case "$(uname -s)" in
  MINGW* | MSYS*)
    WINDOWS=1
    if ! python3 -c '' 2>/dev/null && python -c '' 2>/dev/null; then
      python3() { python "$@"; }
    fi ;;
esac

# file_mode <archivo>: sus permisos en octal. GNU y BSD (macOS) no los preguntan igual
file_mode() {
  stat -L -c %a -- "$1" 2>/dev/null || stat -L -f %Lp -- "$1"
}

# check_passphrase_file <archivo>: falla, y dice por qué, si con él no se debe cifrar
check_passphrase_file() {
  command -v gpg >/dev/null || { echo "Se requiere gpg (GnuPG) para los backups cifrados" >&2; return 1; }
  if [ ! -f "$1" ] || [ ! -r "$1" ]; then
    echo "No se puede leer el archivo con la frase de paso: $1" >&2; return 1
  fi
  # Quien la lee abre todos los backups
  if [ "$WINDOWS" -eq 1 ]; then
    echo "Aviso: en Windows no se comprueba quién puede leer $1 (míralo con icacls)" >&2
  elif [ $((0$(file_mode "$1") & 077)) -ne 0 ]; then
    echo "$1 lo pueden leer otros usuarios: chmod 600" >&2; return 1
  fi
  # GnuPG solo usa la primera línea
  if [ -z "$(head -n 1 -- "$1" | tr -d '[:space:]')" ]; then
    echo "La primera línea de $1 está vacía" >&2; return 1
  fi
}

# Un directorio propio cada vez: ni toca el llavero del usuario ni necesita uno (cron)
_backup_gpg() {
  local home rc=0
  home="$(mktemp -d)"
  gpg --homedir "$home" --no-autostart --batch --no-tty --quiet --pinentry-mode loopback "$@" || rc=$?
  rm -rf -- "$home"
  return "$rc"
}

# encrypt <archivo-con-la-frase>: cifra la entrada estándar hacia la salida estándar
encrypt() {
  _backup_gpg --passphrase-file "$1" --symmetric --cipher-algo AES256 \
    --s2k-digest-algo SHA512 --s2k-count 65011712 --compress-algo none
}

# decrypt <archivo-con-la-frase> <cifrado> <destino>: falla si la frase no es esa, o si el
# archivo está dañado o no está cifrado; entonces no deja el destino
decrypt() {
  local status rc=0
  # GnuPG también da por bueno un mensaje que no está cifrado: quien pueda escribir donde se
  # guardan los backups cambiaría uno por otro sin saber la frase. Solo el estado dice si lo estaba
  status="$(mktemp)"
  _backup_gpg --passphrase-file "$1" --status-file "$status" --output "$3" --decrypt "$2" || rc=$?
  [ "$rc" -ne 0 ] || grep -xF '[GNUPG:] DECRYPTION_OKAY' "$status" >/dev/null || rc=1
  rm -f -- "$status"
  if [ "$rc" -ne 0 ]; then
    rm -f -- "$3"
    echo "No se pudo descifrar $2: la frase de paso no es esa, o el archivo está dañado o no está cifrado" >&2
    return 1
  fi
}
