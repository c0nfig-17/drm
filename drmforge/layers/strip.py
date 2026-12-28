"""Capa post-build: strip de símbolos y metadatos del binario protegido.

El payload interior ya va cifrado, así que esta capa limpia el ENVOLTORIO
(el loader): tablas de símbolos, build-id, notas y comentarios del
compilador. Sin impacto en ejecución ni rendimiento.
"""
from __future__ import annotations

import os
from typing import Any

from .. import toolchain
from ..logging_util import BuildLogger, STATUS_SKIPPED

# Secciones no esenciales que intentamos eliminar (si no existen, se ignora).
_EXTRA_SECTIONS = [
    ".comment",
    ".note.ABI-tag",
    ".note.gnu.build-id",
    ".note.gnu.property",
    ".note",
]


def strip(path: str, cfg: dict[str, Any], log: BuildLogger) -> None:
    entry = cfg["controls"].get("post.strip", {})
    if not entry.get("enabled", True):
        log.event("strip", "aplicar", STATUS_SKIPPED, "deshabilitado en config")
        return
    if not toolchain.have("strip"):
        log.event("strip", "aplicar", STATUS_SKIPPED, "'strip' no disponible")
        return

    with log.stage("strip", "quitar símbolos y metadatos") as st:
        before = os.path.getsize(path)
        toolchain.run(["strip", "--strip-all", path])
        removed = []
        if toolchain.have("objcopy"):
            for sec in _EXTRA_SECTIONS:
                res = toolchain.run(["objcopy", "--remove-section", sec, path],
                                    check=False)
                if res.rc == 0:
                    removed.append(sec)
        after = os.path.getsize(path)
        detail = f"{before}→{after} bytes; símbolos eliminados"
        if removed:
            detail += f"; secciones quitadas: {', '.join(removed)}"
        if entry.get("strip_section_headers"):
            # La eliminación total de la tabla de secciones es frágil y
            # específica de ELF; se deja como no implementado (honestidad).
            st.warn(detail + " · (strip_section_headers aún no implementado)")
        else:
            st.ok(detail)
