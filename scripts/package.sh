#!/bin/sh
# Construye el instalador .pkg (sin firmar) en target/pkg/.
# Uso: ./scripts/package.sh
set -eu
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export COPYFILE_DISABLE=1
VERSION="$(sed -n 's/^version = "\(.*\)"/\1/p' "$ROOT/Cargo.toml" | head -1)"
APP="$ROOT/target/release/bundle/macos/Distraction Block.app"
WORK="$ROOT/target/pkg"
OUT="$WORK/DistractionBlock-$VERSION.pkg"

(cd "$ROOT/app" && cargo tauri build)

rm -rf "$WORK"
mkdir -p "$WORK/root/Applications" "$WORK/scripts"
ditto --norsrc --noextattr --noqtn "$APP" "$WORK/root/Applications/Distraction Block.app"
xattr -cr "$WORK/root"
cp "$ROOT/packaging/scripts/preinstall" "$ROOT/packaging/scripts/postinstall" "$WORK/scripts/"
# preinstall corre antes de copiar la app: lleva su propia copia del script único.
cp "$ROOT/app/resources/service.sh" "$WORK/scripts/service.sh"
chmod 755 "$WORK/scripts/"*

pkgbuild --analyze --root "$WORK/root" "$WORK/component.plist"
plutil -replace 0.BundleIsRelocatable -bool NO "$WORK/component.plist"
pkgbuild --root "$WORK/root" --component-plist "$WORK/component.plist" \
  --scripts "$WORK/scripts" --identifier com.distractionblock.pkg \
  --version "$VERSION" --install-location / "$WORK/component.pkg"

sed "s/__VERSION__/$VERSION/" "$ROOT/packaging/distribution.xml" > "$WORK/distribution.xml"
productbuild --distribution "$WORK/distribution.xml" --resources "$ROOT/packaging/resources" \
  --package-path "$WORK" "$OUT"
rm "$WORK/component.pkg"
echo "Instalador: $OUT"

# DMG bonito que envuelve el .pkg (dmgbuild fija ventana y fondo sin abrir Finder).
# El .pkg lleva el icono de la app (icono personalizado de Finder, que ditto conserva).
osascript -l JavaScript -e 'function run(a) { ObjC.import("AppKit");
  const img = $.NSImage.alloc.initWithContentsOfFile(a[0]);
  if (!$.NSWorkspace.sharedWorkspace.setIconForFileOptions(img, a[1], 0)) throw "setIcon" }' \
  "$ROOT/app/icons/icon.icns" "$OUT"
VENV="$ROOT/target/dmg-venv"
if [ ! -x "$VENV/bin/dmgbuild" ]; then
  rm -rf "$VENV"
  python3 -m venv "$VENV"
  "$VENV/bin/pip" install -q dmgbuild==1.6.7
fi
DMG="$WORK/DistractionBlock-$VERSION.dmg"
"$VENV/bin/dmgbuild" -s "$ROOT/packaging/dmg/settings.py" -D pkg="$OUT" \
  -D dir="$ROOT/packaging/dmg" -D icon="$ROOT/app/icons/icon.icns" "Distraction Block" "$DMG"
echo "Imagen de disco: $DMG"
