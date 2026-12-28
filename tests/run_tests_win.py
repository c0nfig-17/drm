#!/usr/bin/env python3
"""Suite de pruebas del backend Windows de DRM-Forge.

Qué se puede validar AQUÍ (sin Windows):
  - lógica portable: AEAD (vector RFC 8439 + interop C/Python + tamper),
    hash ror13 C==Python, unwrap de datos (.drmc) byte-idéntico.
  - parsing PE del loader (exports por hash, imports, relocs) contra objdump.
  - build: el PE protegido es válido y NO filtra técnicas (strings/IAT).
Lo que NO: ejecutar el .exe (anti-debug en vivo, mapeo en memoria) -> Windows real.

Las pruebas que requieren mingw se omiten si no está instalado.
"""
from __future__ import annotations

import os
import shutil
import struct
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from drmforge import config as C          # noqa: E402
from drmforge import crypto, winhash      # noqa: E402
from drmforge.layers import pack_win, protect_data, runtime_lib_win  # noqa: E402
from drmforge.logging_util import BuildLogger  # noqa: E402

OK = FAIL = 0


def check(name, cond, extra=""):
    global OK, FAIL
    tag = "\033[32mPASS\033[0m" if cond else "\033[31mFAIL\033[0m"
    print(f"  [{tag}] {name}" + (f" — {extra}" if extra else ""))
    OK += bool(cond); FAIL += (not cond)


def sh(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, **kw)


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WINSTUB = os.path.join(ROOT, "drmforge", "winstub")
STUB = os.path.join(ROOT, "drmforge", "stub")
CSRC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "csrc")
MINGW = shutil.which("x86_64-w64-mingw32-gcc")
OBJDUMP = shutil.which("x86_64-w64-mingw32-objdump")
GCC = shutil.which("gcc") or shutil.which("cc")


def main():
    wd = tempfile.mkdtemp(prefix="drmf_wintests_")
    try:
        _run(wd)
    finally:
        shutil.rmtree(wd, ignore_errors=True)
    print(f"\nResultado Windows: {OK} OK, {FAIL} fallos")
    return 1 if FAIL else 0


def _run(wd):
    # ---- 1) AEAD vector RFC 8439 (solo Python) ----
    print("== AEAD: vector oficial RFC 8439 ==")
    key = bytes(range(0x80, 0xa0))
    nonce = bytes([7, 0, 0, 0, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47])
    aad = bytes([0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7])
    pt = (b"Ladies and Gentlemen of the class of '99: If I could offer you only "
          b"one tip for the future, sunscreen would be it.")
    ct, tag = crypto.aead_encrypt(key, nonce, pt, aad)
    check("tag == vector RFC", tag == bytes.fromhex("1ae10b594f09e26a7e902ecbd0600691"))
    check("ciphertext == vector RFC", ct[:16] == bytes.fromhex("d31a8d34648e60db7b86afbc53ef7ec2"))
    check("decrypt roundtrip", crypto.aead_decrypt(key, nonce, ct, tag, aad) == pt)
    check("tamper rechazado", crypto.aead_decrypt(key, nonce, ct, bytes([tag[0] ^ 1]) + tag[1:], aad) is None)

    # ---- 2) hash ror13 Python autoconsistente ----
    print("== hash ror13 ==")
    check("hash determinista", winhash.hash_ascii("NtQueryInformationProcess") == 0xb10fd839)

    if not (MINGW and GCC):
        print("\n(mingw/gcc no disponible: se omiten las pruebas de compilación)")
        return

    # ---- 3) hash interop C vs Python ----
    print("== hash: C == Python (mingw+gcc) ==")
    hh = os.path.join(wd, "hash")
    sh([GCC, "-I", WINSTUB, "-O2", "-o", hh,
        os.path.join(CSRC, "hash_harness.c"), os.path.join(WINSTUB, "win_obf.c")], check=True)
    names = ["ntdll.dll", "NtQueryInformationProcess", "IsDebuggerPresent", "frida-agent"]
    cout = sh([hh, *names]).stdout.decode().strip().splitlines()
    pyout = [f"{s} {winhash.hash_ascii(s):08x} {winhash.hash_ascii_upper(s):08x}" for s in names]
    check("hashes idénticos", cout == pyout)

    # ---- 4) AEAD interop C (gcc) ----
    print("== AEAD: interop C<->Python + tamper ==")
    aeadbin = os.path.join(wd, "aead")
    r = sh([GCC, "-I", STUB, "-O2", "-o", aeadbin, os.path.join(CSRC, "aead_harness.c"),
            os.path.join(STUB, "chacha20.c"), os.path.join(STUB, "poly1305.c"),
            os.path.join(STUB, "aead.c")])
    check("harness AEAD compila", r.returncode == 0, r.stderr.decode()[:200])
    k2, n2 = crypto.random_key(), crypto.random_nonce()
    a2, p2 = os.urandom(20), os.urandom(4096)
    c2, t2 = crypto.aead_encrypt(k2, n2, p2, a2)

    def feed(mode, rest):
        hdr = k2 + n2 + struct.pack("<I", len(a2)) + a2 + rest
        return sh([aeadbin, mode], input=hdr).stdout
    dec = feed("dec", t2 + c2)
    check("Python->C descifra", dec[:1] == b"\x00" and dec[1:] == p2)
    enc = feed("enc", p2)
    check("C->Python descifra", crypto.aead_decrypt(k2, n2, enc[:-16], enc[-16:], a2) == p2)
    bad = bytearray(t2 + c2); bad[20] ^= 1
    check("C rechaza tamper", feed("dec", bytes(bad))[:1] == b"\x01")

    # ---- 5) parsing PE contra objdump ----
    print("== parsing PE (exports por hash, imports, relocs) vs objdump ==")
    whello = os.path.join(wd, "whello.exe")
    open(os.path.join(wd, "whello.c"), "w").write(
        '#include <stdio.h>\nint main(int c,char**v){printf("SECRET_PAYLOAD_%d\\n",c);return 7;}\n')
    sh([MINGW, "-O2", "-o", whello, os.path.join(wd, "whello.c")], check=True)
    tdll = os.path.join(wd, "t.dll")
    open(os.path.join(wd, "t.c"), "w").write(
        "__declspec(dllexport) int drmf_add(int a,int b){return a+b;}\n"
        "__declspec(dllexport) int drmf_mul(int a,int b){return a*b;}\n"
        "__declspec(dllexport) const char* drmf_name(void){return \"x\";}\n")
    sh([MINGW, "-O2", "-shared", "-o", tdll, os.path.join(wd, "t.c")], check=True)
    pp = os.path.join(wd, "pp")
    sh([GCC, "-I", WINSTUB, "-O2", "-o", pp, os.path.join(CSRC, "pe_parse_test.c"),
        os.path.join(WINSTUB, "win_obf.c")], check=True)
    out = sh([pp, whello, tdll]).stdout.decode()
    # RVAs de export de objdump
    odp = sh([OBJDUMP, "-p", tdll]).stdout.decode()
    want = {}
    for ln in odp.splitlines():
        p = ln.split()
        if len(p) >= 4 and p[-2:] == ["Export", "RVA"]:
            want[int(p[-3], 16)] = True  # RVA presente
    got = {}
    for ln in out.splitlines():
        if "-> RVA" in ln:
            got[int(ln.split("0x")[1], 16)] = True
    check("exports por hash == objdump", got and set(got) <= set(want), f"RVAs={sorted(hex(x) for x in got)}")
    check("relocs DIR64 en rango", "relocs DIR64 (en rango):" in out and "fuera de rango" not in out)

    # ---- 6) pack windows: PE válido y sin fugas ----
    print("== pack windows (silencioso): PE válido, sin fugas, imports limpios ==")
    cfg = C.default_config("ACME-Secreto", target="windows")
    cfg["log"]["runtime"]["enabled"] = False
    cfg["log"]["runtime"]["sink"] = "none"
    prot = os.path.join(wd, "whello.prot.exe")
    info = pack_win.pack_windows(whello, prot, cfg,
                                 BuildLogger(path=None, console=False), wd)
    data = open(prot, "rb").read()
    check("salida es PE", data[:2] == b"MZ" and info["output_size"] > 0)
    leaks = [b"NtQueryInformationProcess", b"CheckRemoteDebuggerPresent",
             b"win.anti_debug", b"frida", b"ACME-Secreto", b"SECRET_PAYLOAD"]
    present = [m.decode() for m in leaks if m in data]
    check("sin fugas de técnicas/proyecto/payload", not present, f"encontrado={present}")
    imp = sh([OBJDUMP, "-p", prot]).stdout.decode()
    ad = [n for n in ("NtQueryInformationProcess", "IsDebuggerPresent",
                      "CheckRemoteDebuggerPresent", "NtGetContextThread") if n in imp]
    check("IAT sin APIs anti-debug", not ad, f"en IAT={ad}")

    # ---- 7) protect-data: unwrap byte-idéntico + clave mala ----
    print("== protect-data: contenedor .drmc + unwrap en C ==")
    asset = os.path.join(wd, "asset.bin"); open(asset, "wb").write(os.urandom(5000))
    drmc = os.path.join(wd, "asset.drmc"); keyf = os.path.join(wd, "asset.key")
    protect_data.pack_data(asset, drmc, BuildLogger(path=None, console=False), key_out=keyf)
    rc = os.path.join(wd, "rc")
    sh([GCC, "-I", STUB, "-O2", "-o", rc, os.path.join(CSRC, "reveal_check.c"),
        os.path.join(STUB, "chacha20.c"), os.path.join(STUB, "poly1305.c"),
        os.path.join(STUB, "aead.c"), os.path.join(STUB, "drmf_reveal.c")], check=True)
    rec = os.path.join(wd, "rec.bin")
    r = sh([rc, drmc, keyf, rec])
    check("unwrap byte-idéntico", r.returncode == 0 and open(rec, "rb").read() == open(asset, "rb").read())
    badk = os.path.join(wd, "bad.key"); open(badk, "w").write("00" * 32 + "\n")
    check("clave errónea rechazada", sh([rc, drmc, badk, os.path.join(wd, "x")]).returncode != 0)

    # ---- 8) libdrmrt-win: build + enlace en consumidor ----
    print("== libdrmrt-win: compila y enlaza; APIs ocultas ==")
    lib = os.path.join(wd, "libdrmrt_win.a")
    runtime_lib_win.genlib_win(cfg, lib, wd, BuildLogger(path=None, console=False), out_include_dir=wd)
    check("libdrmrt_win.a generada", os.path.getsize(lib) > 0)
    open(os.path.join(wd, "cons.c"), "w").write(
        '#include "drmrt_win.h"\nint main(void){drm_wrt_init();return 0;}\n')
    cons = os.path.join(wd, "cons.exe")
    r = sh([MINGW, os.path.join(wd, "cons.c"), "-I", wd, "-Wl,--whole-archive",
            "-L", wd, "-ldrmrt_win", "-Wl,--no-whole-archive", "-o", cons])
    check("consumidor enlaza", r.returncode == 0, r.stderr.decode()[:200])
    if r.returncode == 0:
        cimp = sh([OBJDUMP, "-p", cons]).stdout.decode()
        cad = [n for n in ("NtQueryInformationProcess", "IsDebuggerPresent") if n in cimp]
        check("consumidor: IAT sin APIs anti-debug", not cad, f"{cad}")


if __name__ == "__main__":
    raise SystemExit(main())
