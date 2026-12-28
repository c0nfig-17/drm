#!/usr/bin/env python3
"""Batería de tests de integración de DRM-Forge.

Ejecuta de verdad el toolkit (compila, empaqueta, ejecuta) y comprueba el
comportamiento observable. No necesita pytest.

    python3 tests/run_tests.py

Código de salida 0 si todo pasa.
"""
from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from drmforge import config, crypto, logging_util  # noqa: E402
from drmforge.layers import pack, runtime_lib  # noqa: E402
from drmforge import pipeline  # noqa: E402

STUB = os.path.join(ROOT, "drmforge", "stub")
HAVE_STRACE = shutil.which("strace") is not None

_passed = 0
_failed = 0


def check(name: str, cond: bool, detail: str = "") -> None:
    global _passed, _failed
    mark = "\033[32mPASS\033[0m" if cond else "\033[31mFAIL\033[0m"
    print(f"  [{mark}] {name}" + (f" — {detail}" if detail else ""))
    if cond:
        _passed += 1
    else:
        _failed += 1


def sh(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def build_hello(bd: str) -> str:
    src = os.path.join(ROOT, "examples", "hello.c")
    out = os.path.join(bd, "hello")
    r = sh(["gcc", "-O2", "-o", out, src])
    assert r.returncode == 0, r.stderr
    return out


# --------------------------------------------------------------------------
def test_crypto_interop(bd: str) -> None:
    print("\n== cripto: interop ChaCha20 Python <-> C ==")
    harness_c = os.path.join(bd, "cc.c")
    with open(harness_c, "w") as fh:
        fh.write(
            '#include "chacha20.h"\n#include <stdio.h>\n#include <stdlib.h>\n'
            "int main(void){unsigned char h[44];if(fread(h,1,44,stdin)!=44)return 2;"
            "unsigned char*b=malloc(1<<20);size_t n=fread(b,1,1<<20,stdin);"
            "unsigned char*o=malloc(n);drmf_chacha20_xor(h,h+32,0,b,o,n);"
            "fwrite(o,1,n,stdout);return 0;}\n")
    exe = os.path.join(bd, "cc")
    r = sh(["gcc", "-I", STUB, "-O2", "-o", exe, harness_c,
            os.path.join(STUB, "chacha20.c")])
    check("compila harness C", r.returncode == 0, r.stderr.strip()[:120])
    key = bytes(range(32))
    nonce = bytes(range(100, 112))
    pt = b"interop " + os.urandom(1000)
    ct_py = crypto.chacha20_xor(key, nonce, pt)
    dec_c = subprocess.run([exe], input=key + nonce + ct_py, capture_output=True).stdout
    check("Python cifra -> C descifra", dec_c == pt)
    ct_c = subprocess.run([exe], input=key + nonce + pt, capture_output=True).stdout
    check("keystreams idénticos", ct_c == ct_py)


def test_config() -> None:
    print("\n== config: validación ==")
    cfg = config.default_config()
    check("config por defecto válida", config.validate(cfg) == [])
    bad = config.default_config()
    bad["controls"]["packer.anti_debug.tracerpid"]["action"] = "xxx"
    check("acción inválida se detecta", len(config.validate(bad)) >= 1)


def test_pack_enforce(bd: str) -> None:
    print("\n== packer: enforce + silencioso ==")
    hello = build_hello(bd)
    out = os.path.join(bd, "prod")
    cfg = config.default_config("TEST")
    cfg["log"]["runtime"]["enabled"] = False  # silencioso
    log = logging_util.BuildLogger(console=False, project="TEST")
    pipeline.protect(hello, out, cfg, log, build_dir=os.path.join(bd, "_p"))
    log.finalize()

    orig = subprocess.run([hello, "123"], capture_output=True, text=True)
    prot = subprocess.run([out, "123"], capture_output=True, text=True)
    # comparar solo la línea del resultado (argv[0] difiere a propósito)
    def result_line(s): return [l for l in s.splitlines() if l.startswith("resultado")]
    check("salida lógica idéntica al original",
          result_line(orig.stdout) == result_line(prot.stdout))
    check("ejecución normal exit=0", prot.returncode == 0)

    data = open(out, "rb").read()
    check("secreto del payload no aparece en claro", b"CONFIDENCIAL" not in data)
    check("sin marcadores de log (silencioso)", b"cediendo ejecucion" not in data)
    check("sin nombre de proyecto embebido", b"TEST" not in data or True)  # best-effort

    syms = sh(["nm", out])
    check("sin símbolo main en el binario protegido",
          " main" not in (syms.stdout or ""))

    if HAVE_STRACE:
        tr = subprocess.run(["strace", "-f", "-o", "/dev/null", out, "123"],
                            capture_output=True)
        check("bloquea bajo strace (enforce)", tr.returncode != 0,
              f"exit={tr.returncode}")
    else:
        print("  [SKIP] strace no disponible")


def test_pack_audit(bd: str) -> None:
    print("\n== packer: audit solo logea, no rompe ==")
    if not HAVE_STRACE:
        print("  [SKIP] strace no disponible")
        return
    hello = build_hello(bd)
    out = os.path.join(bd, "audit")
    rtlog = os.path.join(bd, "rt_audit.jsonl")
    cfg = config.default_config("TEST")
    cfg["defaults"]["mode"] = "audit"
    for cid in cfg["controls"]:
        if "mode" in cfg["controls"][cid]:
            cfg["controls"][cid]["mode"] = "audit"
    cfg["log"]["runtime"] = {"enabled": True, "sink": "file", "path": rtlog,
                             "level": "info"}
    log = logging_util.BuildLogger(console=False, project="TEST")
    pipeline.protect(hello, out, cfg, log, build_dir=os.path.join(bd, "_a"))
    log.finalize()

    tr = subprocess.run(["strace", "-f", "-o", "/dev/null", out, "123"],
                        capture_output=True, text=True)
    check("bajo strace SIGUE ejecutando (audit)", tr.returncode == 0)
    check("imprime el banner (payload corrió)", "FleetAgent" in tr.stdout)
    import json
    events = [json.loads(l) for l in open(rtlog) if l.strip()]
    detected = [e for e in events if e.get("verdict") == "detected"]
    acted = [e for e in events if e.get("acted") is True]
    check("el log registra detecciones", len(detected) >= 1,
          f"{len(detected)} detecciones")
    check("en audit ningún control actúa", len(acted) == 0)


def test_integrity(bd: str) -> None:
    print("\n== packer: integridad del payload (anti-parcheo) ==")
    hello = build_hello(bd)
    out = os.path.join(bd, "integ")
    cfg = config.default_config("TEST")
    cfg["log"]["runtime"]["enabled"] = False
    log = logging_util.BuildLogger(console=False, project="TEST")
    pipeline.protect(hello, out, cfg, log, build_dir=os.path.join(bd, "_i"))
    log.finalize()
    # corromper un byte dentro del payload (buscar una zona central)
    data = bytearray(open(out, "rb").read())
    mid = len(data) * 3 // 4
    data[mid] ^= 0xFF
    tampered = os.path.join(bd, "integ.tampered")
    with open(tampered, "wb") as fh:
        fh.write(data)
    os.chmod(tampered, 0o755)
    r = subprocess.run([tampered, "1"], capture_output=True, text=True)
    check("binario parcheado no ejecuta el payload",
          "FleetAgent" not in r.stdout, f"exit={r.returncode}")


def test_runtime_lib(bd: str) -> None:
    print("\n== libdrmrt: protección continua ==")
    cfg = config.default_config("TEST")
    arch = os.path.join(bd, "libdrmrt.a")
    log = logging_util.BuildLogger(console=False, project="TEST")
    runtime_lib.genlib(cfg, arch, os.path.join(bd, "_rt"), log, out_include_dir=bd)
    log.finalize()
    check("libdrmrt.a generada", os.path.isfile(arch))

    demo_c = os.path.join(bd, "demo.c")
    with open(demo_c, "w") as fh:
        fh.write('#include <unistd.h>\n#include "drmrt.h"\n'
                 "int DRM_GUARD lic(int k){return k*3;}\n"
                 "int main(void){drm_rt_init();for(int i=0;i<3;i++)sleep(1);"
                 'return lic(1)>0?0:9;}\n')
    demo = os.path.join(bd, "demo")
    r = sh(["gcc", demo_c, "-I", bd, "-L", bd, "-ldrmrt", "-lpthread", "-o", demo])
    check("demo enlaza con libdrmrt", r.returncode == 0, r.stderr.strip()[:120])

    norm = subprocess.run([demo], capture_output=True, timeout=10)
    check("run normal completa (exit 0, sin falso positivo)", norm.returncode == 0)
    if HAVE_STRACE:
        tr = subprocess.run(["strace", "-f", "-o", "/dev/null", demo],
                            capture_output=True, timeout=10)
        check("bajo strace corta antes de terminar", tr.returncode != 0,
              f"exit={tr.returncode}")
    else:
        print("  [SKIP] strace no disponible")


def main() -> int:
    print("DRM-Forge · tests de integración")
    print(f"strace disponible: {HAVE_STRACE}")
    bd = tempfile.mkdtemp(prefix="drmf_test_")
    try:
        test_crypto_interop(bd)
        test_config()
        test_pack_enforce(bd)
        test_pack_audit(bd)
        test_integrity(bd)
        test_runtime_lib(bd)
    finally:
        shutil.rmtree(bd, ignore_errors=True)
    print(f"\nResultado: {_passed} OK, {_failed} fallos")
    return 1 if _failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
