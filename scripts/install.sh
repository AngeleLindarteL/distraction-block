#!/bin/sh
# Compila dblockd desde el código fuente e instala el servicio.
# Uso: sudo ./scripts/install.sh
set -eu
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
[ "$(id -u)" = "0" ] || { echo "Ejecuta: sudo $0" >&2; exit 1; }

# Compilar como el usuario que invocó sudo (no como root).
RUSTPATH="/opt/homebrew/opt/rustup/bin:/opt/homebrew/bin:/usr/local/bin"
BUILD="cd '$ROOT' && cargo build -p dblock --bin dblockd --release"
if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != "root" ]; then
  USER_HOME="$(dscl . -read "/Users/$SUDO_USER" NFSHomeDirectory | awk '{print $2}')"
  sudo -u "$SUDO_USER" env "PATH=$RUSTPATH:$USER_HOME/.cargo/bin:/usr/bin:/bin" sh -c "$BUILD"
else
  PATH="$RUSTPATH:$HOME/.cargo/bin:$PATH" sh -c "$BUILD"
fi

exec sh "$ROOT/app/resources/service.sh" install "$ROOT/target/release/dblockd"
