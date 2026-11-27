#!/bin/sh
# Construye el instalador .pkg (sin firmar) en target/pkg/.
# Uso: ./scripts/package.sh
set -eu
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export COPYFILE_DISABLE=1
export PATH="/opt/homebrew/opt/rustup/bin:$HOME/.cargo/bin:$PATH"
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
echo "Instalador: $OUT"
