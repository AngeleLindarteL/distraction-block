#!/bin/sh
# Distraction Block — única implementación de instalación/desinstalación del
# servicio. La usan: el botón «Instalar servicio» de la app, el instalador .pkg
# (preinstall/postinstall), scripts/install.sh y scripts/uninstall.sh.
#
# Uso (como root):
#   service.sh install /ruta/a/dblockd   instala o actualiza y arranca el servicio
#   service.sh stop                      detiene el servicio (restaura la red)
#   service.sh uninstall [--keep-data]   lo elimina y deja la red como estaba
set -u

LABEL="com.distractionblock.dblockd"
DEST="/Library/PrivilegedHelperTools/$LABEL"
PLIST="/Library/LaunchDaemons/$LABEL.plist"
LOGDIR="/Library/Logs/DistractionBlock"
STATEDIR="/Library/Application Support/DistractionBlock"
ANCHOR="com.apple/distractionblock"
HERE="$(cd "$(dirname "$0")" && pwd)"

die() { echo "$*" >&2; exit 1; }
[ "$(id -u)" = "0" ] || die "Este script debe ejecutarse como root."

# Detiene el daemon; al recibir SIGTERM restaura DNS, pf y /etc/hosts.
stop() {
  launchctl bootout "system/$LABEL" 2>/dev/null || true
  i=0
  while pgrep -f "$DEST" >/dev/null 2>&1 && [ $i -lt 40 ]; do sleep 0.5; i=$((i+1)); done
  pkill -9 -f "$DEST" 2>/dev/null || true
}

write_plist() {
  install -m 644 -o root -g wheel "$HERE/$LABEL.plist" "$PLIST" || die "No se pudo copiar el plist"
}

install_service() {
  bin="${1:-}"
  [ -n "$bin" ] && [ -f "$bin" ] || die "No se encuentra el binario dblockd: '$bin'"
  stop
  mkdir -p /Library/PrivilegedHelperTools "$LOGDIR" "$STATEDIR"
  install -m 755 -o root -g wheel "$bin" "$DEST" || die "No se pudo copiar dblockd"
  xattr -c "$DEST" 2>/dev/null || true
  write_plist
  launchctl enable "system/$LABEL" 2>/dev/null || true
  launchctl bootstrap system "$PLIST" || die "launchctl bootstrap falló"
  echo "Distraction Block: servicio instalado y en marcha."
}

# Red de seguridad por si el daemon no pudo limpiar (p. ej. se mató con -9).
restore_network() {
  state="$STATEDIR/state.json"
  if [ -f "$state" ]; then
    /usr/bin/osascript -l JavaScript - "$state" <<'JS' | while IFS="$(printf '\t')" read -r svc servers; do
function run(argv) {
  var s = $.NSString.stringWithContentsOfFileEncodingError(argv[0], $.NSUTF8StringEncoding, null);
  var st = JSON.parse(ObjC.unwrap(s));
  var o = (st.dns && st.dns.originals) || {};
  var out = [];
  for (var k in o) out.push(k + "\t" + (o[k].length ? o[k].join(" ") : "Empty"));
  return out.join("\n");
}
JS
      [ -n "$svc" ] || continue
      # shellcheck disable=SC2086
      networksetup -setdnsservers "$svc" $servers && echo "DNS de «$svc» restaurado ($servers)"
    done
  fi
  networksetup -listallnetworkservices | tail -n +2 | grep -v '^\*' | while read -r svc; do
    if [ "$(networksetup -getdnsservers "$svc" 2>/dev/null)" = "127.0.0.1" ]; then
      networksetup -setdnsservers "$svc" Empty && echo "DNS de «$svc» → automático"
    fi
  done
  pfctl -a "$ANCHOR" -F all >/dev/null 2>&1 || true
  if grep -q '^# >>> distraction-block >>>' /etc/hosts 2>/dev/null; then
    tmp="$(mktemp /etc/hosts.XXXXXX)"
    sed '/^# >>> distraction-block >>>$/,/^# <<< distraction-block <<<$/d' /etc/hosts > "$tmp"
    chmod 644 "$tmp"
    mv "$tmp" /etc/hosts
  fi
  dscacheutil -flushcache
  killall -HUP mDNSResponder 2>/dev/null || true
}

uninstall_service() {
  stop
  rm -f "$PLIST" "$DEST" /var/run/dblockd.sock
  restore_network
  [ "${1:-}" = "--keep-data" ] || rm -rf "$STATEDIR"
  echo "Distraction Block: servicio desinstalado."
}

case "${1:-}" in
  install) shift; install_service "$@" ;;
  stop) stop ;;
  uninstall) shift; uninstall_service "$@" ;;
  *) die "Uso: $0 install <dblockd> | stop | uninstall [--keep-data]" ;;
esac
