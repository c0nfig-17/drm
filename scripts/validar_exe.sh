#!/usr/bin/env bash
# Valida (sin ejecutar) el empaquetado Windows sobre UN .exe/.bin concreto.
# Pensado para que el dueño del binario lo corra en su propia máquina Linux de
# build: el .exe nunca sale de su control.
#
# Uso:  scripts/validar_exe.sh <su.exe> [directorio_salida]
#
# Comprueba: (1) que se empaqueta a un PE válido, (2) que no filtra técnicas ni
# el nombre del proyecto ni cadenas del payload, (3) que la IAT no revela las
# APIs anti-debug, y (4) que el payload descifrado es BYTE A BYTE idéntico al
# original (equivalencia funcional garantizada salvo el modelo de ejecución, que
# se valida en Windows real con tests/windows/).
set -euo pipefail

IN="${1:?uso: validar_exe.sh <su.exe> [outdir]}"
IN="$(readlink -f "$IN")"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUTDIR="${2:-$(dirname "$IN")}"
OUT="$OUTDIR/$(basename "${IN%.*}").protegido.exe"
BD="$(mktemp -d)"
trap 'rm -rf "$BD"' EXIT

echo "== 1) empaquetar (silencioso, memory_then_tempfile) =="
PYTHONPATH="$ROOT" python3 - "$IN" "$OUT" "$BD" <<'PY'
import sys
from drmforge import config as C
from drmforge.logging_util import BuildLogger
from drmforge.layers import pack_win
inp, out, bd = sys.argv[1:4]
cfg = C.default_config("mi-proyecto", target="windows")
cfg["log"]["runtime"]["enabled"] = False
cfg["log"]["runtime"]["sink"] = "none"
cfg["windows"]["run_mode"] = "memory_then_tempfile"
pack_win.pack_windows(inp, out, cfg, BuildLogger(path=None, console=True), bd)
PY

echo; echo "== 2) verify (fugas + IAT) =="
PYTHONPATH="$ROOT" python3 -m drmforge verify -i "$OUT"

echo; echo "== 3) equivalencia: descifrado AEAD == original (byte a byte) =="
PYTHONPATH="$ROOT" python3 - "$IN" "$BD/payload.bin" "$BD/win_gen.h" <<'PY'
import sys, re
from drmforge import crypto
from drmforge.layers.pack_win import CONTAINER_AAD
orig = open(sys.argv[1], "rb").read()
gen = open(sys.argv[3]).read()
def arr(name):
    m = re.search(name + r"\[\d*\]\s*=\s*\{([^}]*)\}", gen)
    return bytes(int(x, 16) for x in re.findall(r"0x[0-9a-fA-F]{2}", m.group(1)))
key = bytes(a ^ b for a, b in zip(arr("DRMF_KEY_OBF"), arr("DRMF_KEY_MASK")))
rec = crypto.aead_decrypt(key, arr("DRMF_NONCE"), open(sys.argv[2], "rb").read(),
                          arr("DRMF_TAG"), CONTAINER_AAD)
ok = rec == orig
print(f"  original  : {len(orig)} bytes")
print(f"  descifrado: {len(rec) if rec else 0} bytes")
print("  RESULTADO :", "IDÉNTICO (el loader reconstruye tu exe exacto)" if ok else "DIFIERE")
sys.exit(0 if ok else 1)
PY

echo; echo "Protegido: $OUT"
echo "Siguiente: cópialo a Windows y valida ejecución/anti-debug con tests/windows/validar.ps1"
