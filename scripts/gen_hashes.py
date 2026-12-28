#!/usr/bin/env python3
"""Regenera drmforge/winstub/win_hashes.h con los hashes ror13 de los nombres
de módulo/API que el loader resuelve en runtime. Idempotente."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from drmforge import winhash as H  # noqa: E402

MODULES = ["ntdll.dll", "kernel32.dll"]
NTDLL = ["NtQueryInformationProcess", "NtGetContextThread"]
KERNEL32 = ["IsDebuggerPresent", "CheckRemoteDebuggerPresent",
            "LoadLibraryA", "GetProcAddress"]


def main() -> None:
    out = Path(__file__).resolve().parent.parent / "drmforge/winstub/win_hashes.h"
    L = ["/* Hashes ror13 precalculados (generado por scripts/gen_hashes.py).",
         " * Evita que nombres de módulo/API aparezcan como literales. */",
         "#ifndef DRMF_WIN_HASHES_H", "#define DRMF_WIN_HASHES_H", "",
         "/* módulos (nombre en MAYÚSCULAS) */"]
    for m in MODULES:
        name = "DRMF_H_MOD_" + m.replace(".", "_").upper()
        L.append(f"#define {name:<28} 0x{H.hash_ascii_upper(m):08x}u")
    L += ["", "/* exports ntdll (sensible a mayúsculas) */"]
    for e in NTDLL:
        L.append(f"#define DRMF_H_{e:<26} 0x{H.hash_ascii(e):08x}u")
    L += ["", "/* exports kernel32 */"]
    for e in KERNEL32:
        L.append(f"#define DRMF_H_{e:<26} 0x{H.hash_ascii(e):08x}u")
    L += ["", "#endif", ""]
    out.write_text("\n".join(L))
    print(f"escrito {out}")


if __name__ == "__main__":
    main()
