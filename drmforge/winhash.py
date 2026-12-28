"""Hash ror13-add, gemelo de drmforge/winstub/win_obf.c.

Lo usa el empaquetador para precalcular los hashes de las APIs/módulos que el
loader resuelve en runtime, de modo que ni los nombres ni la IAT queden en el
binario.
"""
from __future__ import annotations

_MASK = 0xFFFFFFFF


def _ror32(v: int, c: int) -> int:
    return ((v >> c) | (v << (32 - c))) & _MASK


def hash_bytes(data: bytes) -> int:
    h = 0
    for b in data:
        h = _ror32(h, 13)
        h = (h + b) & _MASK
    return h


def hash_ascii(s: str) -> int:
    """Hash de nombre de export (sensible a mayúsculas)."""
    return hash_bytes(s.encode("ascii"))


def hash_ascii_upper(s: str) -> int:
    """Hash de nombre de módulo (insensible a mayúsculas)."""
    return hash_bytes(s.upper().encode("ascii"))
