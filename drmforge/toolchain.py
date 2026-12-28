"""Acceso a la toolchain del sistema (compilador, objcopy, strip...)."""
from __future__ import annotations

import os
import shutil
import subprocess
from dataclasses import dataclass


class ToolchainError(RuntimeError):
    pass


@dataclass
class RunResult:
    cmd: list[str]
    rc: int
    stdout: str
    stderr: str


def have(tool: str) -> bool:
    return shutil.which(tool) is not None


def pick_cc() -> str:
    for cc in ("gcc", "clang", "cc"):
        if have(cc):
            return cc
    raise ToolchainError("no se encontró compilador C (gcc/clang/cc)")


def run(cmd: list[str], cwd: str | None = None, check: bool = True) -> RunResult:
    proc = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
    res = RunResult(cmd=cmd, rc=proc.returncode, stdout=proc.stdout,
                    stderr=proc.stderr)
    if check and proc.returncode != 0:
        raise ToolchainError(
            f"comando falló ({proc.returncode}): {' '.join(cmd)}\n{proc.stderr.strip()}")
    return res


def objcopy_binary_to_object(bin_path: str, obj_path: str) -> None:
    """Convierte un blob binario en un .o con símbolos _binary_<nombre>_start/end.

    IMPORTANTE: el nombre del símbolo depende del NOMBRE del fichero de entrada,
    así que llamamos a objcopy con el basename y cwd en su carpeta para obtener
    siempre `_binary_payload_bin_start` (ver loader.c).
    """
    cwd = os.path.dirname(bin_path) or "."
    base = os.path.basename(bin_path)
    out_base = os.path.basename(obj_path)
    run(["objcopy", "-I", "binary", "-O", "elf64-x86-64",
         "-B", "i386:x86-64", base, out_base], cwd=cwd)


def objcopy_binary_to_object_win(bin_path: str, obj_path: str,
                                 objcopy: str = "x86_64-w64-mingw32-objcopy") -> None:
    """Como objcopy_binary_to_object pero produciendo un objeto PE/COFF x64
    (para enlazar con mingw). Símbolos _binary_payload_bin_start/_end."""
    cwd = os.path.dirname(bin_path) or "."
    base = os.path.basename(bin_path)
    out_base = os.path.basename(obj_path)
    run([objcopy, "-I", "binary", "-O", "pe-x86-64",
         "-B", "i386:x86-64", base, out_base], cwd=cwd)


def host_is_elf64_x86_64() -> bool:
    import platform
    return platform.machine() in ("x86_64", "amd64")
