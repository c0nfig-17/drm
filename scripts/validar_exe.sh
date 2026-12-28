#!/usr/bin/env bash
# Validación estática local del empaquetado Windows sobre UN .exe/.bin.
# El binario nunca sale de tu equipo. Wrapper de scripts/validar_exe.py.
# Uso: scripts/validar_exe.sh <su.exe> [directorio_salida]
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
exec python3 "$ROOT/scripts/validar_exe.py" "$@"
