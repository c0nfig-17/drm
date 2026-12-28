"""Orquestador del pipeline de protección.

Aplica las capas según la configuración, en orden, registrando cada paso.
Si la validación de config falla, no se ejecuta nada (falla pronto y claro).
"""
from __future__ import annotations

import os
import shutil
import tempfile
from typing import Any

from . import config as cfgmod
from .layers import pack as packlayer
from .layers import pack_win as packwinlayer
from .layers import strip as striplayer
from .logging_util import BuildLogger, STATUS_FAILED, STATUS_OK, STATUS_SKIPPED


class PipelineError(RuntimeError):
    pass


def protect(input_path: str, output_path: str, cfg: dict[str, Any],
            log: BuildLogger, build_dir: str | None = None) -> dict[str, Any]:
    if not os.path.isfile(input_path):
        log.event("input", "leer", STATUS_FAILED, f"no existe: {input_path}")
        raise PipelineError(f"binario de entrada no encontrado: {input_path}")

    problems = cfgmod.validate(cfg)
    if problems:
        for p in problems:
            log.event("config", "validar", STATUS_FAILED, p)
        raise PipelineError(f"configuración inválida ({len(problems)} problemas)")
    log.event("config", "validar", STATUS_OK, "configuración válida")

    tmp_created = False
    if build_dir is None:
        build_dir = tempfile.mkdtemp(prefix="drmf_build_")
        tmp_created = True
    os.makedirs(build_dir, exist_ok=True)

    target = cfg.get("target", "linux")
    info: dict[str, Any] = {}
    try:
        if target == "windows":
            # El packer Windows cross-compila con mingw y hace el strip él mismo
            # (-s). No aplica la capa strip de Linux (ELF) ni chmod.
            info = packwinlayer.pack_windows(input_path, output_path, cfg, log, build_dir)
        else:
            if cfg.get("packer", {}).get("enabled", True):
                info = packlayer.pack(input_path, output_path, cfg, log, build_dir)
            else:
                shutil.copy2(input_path, output_path)
                log.event("pack", "empaquetar", STATUS_SKIPPED,
                          "packer desactivado; copia directa del binario")
            striplayer.strip(output_path, cfg, log)
            os.chmod(output_path, 0o755)
    finally:
        if tmp_created:
            shutil.rmtree(build_dir, ignore_errors=True)

    return info
