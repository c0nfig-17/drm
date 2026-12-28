#!/usr/bin/env python3
"""Validación estática LOCAL del empaquetado Windows sobre un .exe/.bin concreto.

Pensado para ejecutarse en la propia máquina del dueño del binario (Windows o
Linux): el binario NUNCA sale de tu equipo. No requiere subirlo a ningún sitio.

Uso:
    python scripts/validar_exe.py <app.exe> [directorio_salida]

Comprueba:
  1) que se empaqueta a un PE válido,
  2) que no filtra técnicas ni cadenas (verify: fugas + IAT),
  3) que el payload descifrado (AEAD) es BYTE A BYTE idéntico al original
     (equivalencia funcional garantizada salvo el modelo de ejecución).

No EJECUTA el PE. La validación funcional/anti-debug en vivo va en Windows real
con tests/windows/validar.ps1.
"""
from __future__ import annotations
import argparse
import os
import re
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))

from drmforge import config as C, crypto            # noqa: E402
from drmforge.logging_util import BuildLogger        # noqa: E402
from drmforge.layers import pack_win                 # noqa: E402
from drmforge.layers.pack_win import CONTAINER_AAD   # noqa: E402
from drmforge.cli import cmd_verify                   # noqa: E402


def _arr(gen: str, name: str) -> bytes:
    m = re.search(name + r"\[\d*\]\s*=\s*\{([^}]*)\}", gen)
    if not m:
        raise RuntimeError(f"no encuentro {name} en win_gen.h")
    return bytes(int(x, 16) for x in re.findall(r"0x[0-9a-fA-F]{2}", m.group(1)))


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print("uso: python scripts/validar_exe.py <app.exe> [outdir]")
        return 2
    inp = os.path.abspath(argv[1])
    if not os.path.isfile(inp):
        print(f"no existe: {inp}")
        return 2
    outdir = os.path.abspath(argv[2]) if len(argv) > 2 else os.path.dirname(inp)
    stem = os.path.splitext(os.path.basename(inp))[0]
    out = os.path.join(outdir, stem + ".protegido.exe")
    bd = tempfile.mkdtemp(prefix="drmval_")
    try:
        print("== 1) empaquetar (silencioso, memory_then_tempfile) ==")
        cfg = C.default_config("mi-proyecto", target="windows")
        cfg["log"]["runtime"]["enabled"] = False
        cfg["log"]["runtime"]["sink"] = "none"
        cfg["windows"]["run_mode"] = "memory_then_tempfile"
        pack_win.pack_windows(inp, out, cfg, BuildLogger(path=None, console=True), bd)

        print("\n== 2) verify (fugas + IAT) ==")
        cmd_verify(argparse.Namespace(input=out))

        print("\n== 3) equivalencia: descifrado AEAD == original (byte a byte) ==")
        gen = open(os.path.join(bd, "win_gen.h")).read()
        key = bytes(a ^ b for a, b in zip(_arr(gen, "DRMF_KEY_OBF"),
                                          _arr(gen, "DRMF_KEY_MASK")))
        ct = open(os.path.join(bd, "payload.bin"), "rb").read()
        rec = crypto.aead_decrypt(key, _arr(gen, "DRMF_NONCE"), ct,
                                  _arr(gen, "DRMF_TAG"), CONTAINER_AAD)
        orig = open(inp, "rb").read()
        ok = rec == orig
        print(f"  original  : {len(orig)} bytes")
        print(f"  descifrado: {len(rec) if rec else 0} bytes")
        print("  RESULTADO :", "IDENTICO (el loader reconstruye tu exe exacto)"
              if ok else "DIFIERE")
        print(f"\nProtegido: {out}")
        print("Siguiente: ejecutalo en Windows y valida anti-debug con "
              "tests/windows/validar.ps1")
        return 0 if ok else 1
    finally:
        shutil.rmtree(bd, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
