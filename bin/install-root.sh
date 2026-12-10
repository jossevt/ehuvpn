#!/bin/bash
# Uso (lo llama `ehuvpn instalar` / `ehuvpn desinstalar`):
#   sudo bash bin/install-root.sh install USUARIO
#   sudo bash bin/install-root.sh uninstall
set -euo pipefail
DEST=/usr/local/lib/ehuvpn
SUDOERS=/etc/sudoers.d/ehuvpn
SRC="$(cd "$(dirname "$0")/.." && pwd)"

[ "$(id -u)" -eq 0 ] || { echo "hace falta sudo" >&2; exit 1; }

case "${1:-}" in
  install)
    user="${2:?falta el usuario}"
    id "$user" >/dev/null
    # 1. copia del código, de root y no escribible por nadie más
    rm -rf "$DEST.tmp"
    mkdir -p "$DEST.tmp"
    rsync -a --exclude __pycache__ "$SRC/fortivpn" "$DEST.tmp/"
    cp "$SRC/bin/ehuvpn-root.py" "$DEST.tmp/"
    if [ -x "$SRC/build/EhuVpnMenu" ]; then                 # icono de la barra de menús
      cp "$SRC/build/EhuVpnMenu" "$DEST.tmp/"
    fi
    chown -R root:wheel "$DEST.tmp"
    chmod -R u=rwX,go=rX "$DEST.tmp"
    rm -rf "$DEST"
    mv "$DEST.tmp" "$DEST"
    echo "Código copiado a $DEST (root:wheel, solo lectura para los demás)."
    # 2. regla de sudo: SOLO esa copia, con el python del sistema (de root)
    tmp="$(mktemp)"
    printf '%s ALL=(root) NOPASSWD: /usr/bin/python3 -I %s/ehuvpn-root.py *\n' "$user" "$DEST" > "$tmp"
    visudo -cf "$tmp" >/dev/null
    install -m 0440 -o root -g wheel "$tmp" "$SUDOERS"
    rm -f "$tmp"
    echo "Regla instalada en $SUDOERS:"
    sed 's/^/  /' "$SUDOERS"
    ;;
  uninstall)
    rm -f "$SUDOERS"
    rm -rf "$DEST"
    echo "Quitados $SUDOERS y $DEST: ehuvpn vuelve a pedir la contraseña de sudo."
    ;;
  *) echo "uso: $0 install USUARIO | uninstall" >&2; exit 2 ;;
esac
