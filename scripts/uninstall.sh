#!/bin/sh
# Desinstala el servicio y deja la red como estaba.
# Uso: sudo ./scripts/uninstall.sh [--keep-data]
# (La app se borra arrastrándola desde /Applications a la papelera.)
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
exec sh "$ROOT/app/resources/service.sh" uninstall "$@"
