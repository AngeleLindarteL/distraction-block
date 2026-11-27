#!/bin/sh
# Builds the release daemon and places it in app/resources so `cargo tauri build`
# bundles it inside the .app (Contents/Resources/dblockd).
set -eu
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
cargo build -p dblock --bin dblockd --release
cp "$ROOT/target/release/dblockd" "$ROOT/app/resources/dblockd"
chmod 755 "$ROOT/app/resources/dblockd" "$ROOT/app/resources/service.sh"
