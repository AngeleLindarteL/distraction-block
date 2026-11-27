#!/bin/sh
# Compila dblockd desde el código fuente e instala el servicio.
# Uso: sudo ./scripts/install.sh   (cargo debe estar en el PATH de tu usuario)
set -eu
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
[ "$(id -u)" = "0" ] || { echo "Ejecuta: sudo $0" >&2; exit 1; }

# Compilar como el usuario que invocó sudo (no como root), con su entorno.
BUILD="cd '$ROOT' && cargo build -p dblock --bin dblockd --release"
if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != "root" ]; then
  sudo -u "$SUDO_USER" -i sh -c "$BUILD"
else
  sh -c "$BUILD"
fi

exec sh "$ROOT/app/resources/service.sh" install "$ROOT/target/release/dblockd"
