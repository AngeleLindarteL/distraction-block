#!/bin/sh
# Distraction Block — única implementación de instalación/desinstalación del
# servicio. La usan: la app («Instalar servicio» / «Desinstalar»), el
# instalador .pkg (preinstall/postinstall), scripts/install.sh y
# scripts/uninstall.sh. La restauración de la red la hace el propio dblockd.
#
# También instala el LaunchAgent que abre la app oculta al iniciar sesión
# (muestra los avisos de bloqueo); se activa en el siguiente inicio de sesión
# o al abrir la app.
#
# Uso (como root):
#   service.sh install /ruta/a/dblockd   instala o actualiza y arranca el servicio
#   service.sh stop                      detiene el servicio (restaura la red)
#   service.sh uninstall [--keep-data]   lo elimina y deja la red como estaba
set -u

LABEL="com.distractionblock.dblockd"
DEST="/Library/PrivilegedHelperTools/$LABEL"
PLIST="/Library/LaunchDaemons/$LABEL.plist"
AGENT="com.distractionblock.agent"
AGENT_PLIST="/Library/LaunchAgents/$AGENT.plist"
LOGDIR="/Library/Logs/DistractionBlock"
STATEDIR="/Library/Application Support/DistractionBlock"
HERE="$(cd "$(dirname "$0")" && pwd)"

die() { echo "$*" >&2; exit 1; }
[ "$(id -u)" = "0" ] || die "Este script debe ejecutarse como root."

# Detiene el daemon; al recibir SIGTERM restaura DNS, pf, /etc/hosts y navegadores.
stop() {
  launchctl bootout "system/$LABEL" 2>/dev/null || true
  i=0
  while pgrep -f "$DEST" >/dev/null 2>&1 && [ $i -lt 40 ]; do sleep 0.5; i=$((i+1)); done
  pkill -9 -f "$DEST" 2>/dev/null || true
}

install_service() {
  bin="${1:-}"
  [ -n "$bin" ] && [ -f "$bin" ] || die "No se encuentra el binario dblockd: '$bin'"
  stop
  mkdir -p /Library/PrivilegedHelperTools "$LOGDIR" "$STATEDIR"
  install -m 755 -o root -g wheel "$bin" "$DEST" || die "No se pudo copiar dblockd"
  xattr -c "$DEST" 2>/dev/null || true
  install -m 644 -o root -g wheel "$HERE/$LABEL.plist" "$PLIST" || die "No se pudo copiar el plist"
  mkdir -p /Library/LaunchAgents
  install -m 644 -o root -g wheel "$HERE/$AGENT.plist" "$AGENT_PLIST" || die "No se pudo copiar el LaunchAgent"
  launchctl enable "system/$LABEL" 2>/dev/null || true
  launchctl bootstrap system "$PLIST" || die "launchctl bootstrap falló"
  echo "Distraction Block: servicio instalado y en marcha."
}

uninstall_service() {
  stop
  # Red de seguridad (p. ej. si el daemon murió con -9): deshace lo que el
  # estado guardado dice que hicimos, con el mismo código del daemon.
  [ -x "$DEST" ] && "$DEST" --restore
  rm -f "$PLIST" "$AGENT_PLIST" "$DEST" /var/run/dblockd.sock
  [ "${1:-}" = "--keep-data" ] || rm -rf "$STATEDIR"
  echo "Distraction Block: servicio desinstalado."
}

case "${1:-}" in
  install) shift; install_service "$@" ;;
  stop) stop ;;
  uninstall) shift; uninstall_service "$@" ;;
  *) die "Uso: $0 install <dblockd> | stop | uninstall [--keep-data]" ;;
esac
