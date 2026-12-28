"""Genera y compila libdrmrt.a configurada a partir del drm.yaml.

A diferencia del packer (post-build), esta librería la enlaza el desarrollador
en su aplicación para obtener protección CONTINUA en proceso. `drm genlib`
produce un libdrmrt.a con la configuración ya embebida.
"""
from __future__ import annotations

import os
import shutil
from typing import Any

from .. import config as cfgmod
from .. import toolchain
from ..logging_util import BuildLogger

STUB_DIR = os.path.normpath(os.path.join(os.path.dirname(__file__), "..", "stub"))
RT_DIR = os.path.normpath(os.path.join(os.path.dirname(__file__), "..", "..", "runtime"))
RT_SRC = os.path.join(RT_DIR, "src")
RT_INC = os.path.join(RT_DIR, "include")

# fuentes compartidas con el stub + motor de runtime
SHARED_SOURCES = ["antidebug.c", "sha256.c", "drmf_common.c", "drmf_log.c"]
RT_SOURCES = ["drmrt.c"]

_MODULE_ENUM = {
    "runtime.tracerpid_poll": "DRMF_MOD_TRACERPID_POLL",
    "runtime.self_integrity": "DRMF_MOD_SELF_INTEGRITY",
    "runtime.breakpoint_scan": "DRMF_MOD_BREAKPOINT_SCAN",
}
_MODE_ENUM = {"audit": "DRMF_MODE_AUDIT", "enforce": "DRMF_MODE_ENFORCE"}
_ACTION_ENUM = {"exit": "DRMF_ACT_EXIT", "delayed": "DRMF_ACT_DELAYED",
                "refuse": "DRMF_ACT_REFUSE"}
_SINK_ENUM = {"none": 0, "stderr": 1, "file": 2}
_LEVEL_ENUM = {"debug": 0, "info": 1, "warn": 2, "error": 3}


def generate_rt_header(cfg: dict[str, Any], path: str) -> dict[str, Any]:
    rt = cfg["log"]["runtime"]
    sink = 0 if not rt.get("enabled", True) else _SINK_ENUM.get(rt.get("sink", "stderr"), 1)
    silent = (sink == 0)
    level = _LEVEL_ENUM.get(rt.get("level", "info"), 1)
    log_path = rt.get("path", "") or ""
    project = "" if silent else cfg.get("project", "")
    decoy = int(cfg["packer"].get("decoy_exit", 1))

    rows = []
    tick = 1000
    for ctrl, entry in cfgmod.enabled_controls(cfg, component=cfgmod.COMP_RUNTIME):
        if ctrl.id not in _MODULE_ENUM:
            continue
        mode = cfgmod.effective_mode(cfg, entry)
        action = entry.get("action", "delayed")
        interval = int(entry.get("interval_ms", 0) or 0)
        if interval:
            tick = min(tick, interval)
        rows.append((ctrl.id, _MODULE_ENUM[ctrl.id], _MODE_ENUM[mode],
                     _ACTION_ENUM.get(action, "DRMF_ACT_DELAYED"), interval))

    lines = ["/* Generado por DRM-Forge (genlib). NO EDITAR. */",
             "#ifndef DRMRT_GEN_H", "#define DRMRT_GEN_H",
             '#include "drmf_common.h"', "",
             f'#define DRMRT_PROJECT "{project}"',
             f"#define DRMRT_DECOY_EXIT {decoy}",
             f"#define DRMRT_LOG_SINK {sink}",
             f'#define DRMRT_LOG_PATH "{log_path}"',
             f"#define DRMRT_LOG_LEVEL {level}",
             f"#define DRMRT_TICK_MS {tick}", "",
             "static const drmf_control_t DRMRT_CONTROLS[] = {"]
    if rows:
        for _cid, mod, mode, act, interval in rows:
            lines.append(f"    {{ {mod}, {mode}, {act}, {interval} }},")
    else:
        lines.append("    { 0, 0, 0, 0 }, /* placeholder; N=0 */")
    lines += ["};", f"#define DRMRT_CONTROLS_N {len(rows)}", "",
              "#endif /* DRMRT_GEN_H */"]

    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    return {"silent": silent, "n_modules": len(rows),
            "module_ids": [r[0] for r in rows], "tick_ms": tick}


def genlib(cfg: dict[str, Any], out_archive: str, build_dir: str,
           log: BuildLogger, out_include_dir: str | None = None) -> dict[str, Any]:
    cc = toolchain.pick_cc()
    info: dict[str, Any] = {}
    os.makedirs(build_dir, exist_ok=True)

    with log.stage("genlib", "generar configuración de runtime") as st:
        gen_h = os.path.join(build_dir, "drmrt_gen.h")
        gi = generate_rt_header(cfg, gen_h)
        info.update(gi)
        st.ok(f"{gi['n_modules']} módulos de runtime, tick={gi['tick_ms']}ms"
              + (" · silencioso" if gi["silent"] else ""))

    with log.stage("genlib", "compilar objetos") as st:
        objs = []
        base_flags = ["-O2", "-fPIC", "-ffunction-sections", "-fdata-sections",
                      "-I", build_dir, "-I", STUB_DIR, "-I", RT_INC, "-I", RT_SRC]
        if info.get("silent"):
            base_flags.append("-DDRMF_SILENT")
        srcs = [(RT_SRC, s) for s in RT_SOURCES] + [(STUB_DIR, s) for s in SHARED_SOURCES]
        for srcdir, name in srcs:
            obj = os.path.join(build_dir, name.replace(".c", ".o"))
            toolchain.run([cc, "-c", *base_flags, os.path.join(srcdir, name), "-o", obj])
            objs.append(obj)
        st.ok(f"{len(objs)} objetos compilados")

    with log.stage("genlib", "archivar libdrmrt.a") as st:
        toolchain.run(["ar", "rcs", out_archive, *objs])
        if out_include_dir:
            os.makedirs(out_include_dir, exist_ok=True)
            shutil.copy2(os.path.join(RT_INC, "drmrt.h"),
                         os.path.join(out_include_dir, "drmrt.h"))
        st.ok(f"{out_archive} ({os.path.getsize(out_archive)} bytes)")

    return info
