"""Genera libdrmrt_win.a (protección continua Windows, link-time) con mingw.

Como la versión Linux: produce un .a estático + la cabecera drmrt_win.h. En el
modo lean actual, un control de runtime en 'audit' no se compila (no hay logging
de runtime en Windows todavía); usa enforce para que actúe. Requiere validación
en Windows real.
"""
from __future__ import annotations

import os
import shutil
from typing import Any

from .. import config as cfgmod
from ..logging_util import BuildLogger
from .. import toolchain

WINSTUB_DIR = os.path.normpath(os.path.join(os.path.dirname(__file__), "..", "winstub"))
RT_DIR = os.path.normpath(os.path.join(os.path.dirname(__file__), "..", "..", "runtime-win"))

_ACTION = {"exit": 1, "delayed": 2}  # WACT_EXIT / WACT_DELAYED


def _enabled_enforce(cfg, cid):
    e = cfg["controls"].get(cid, {})
    on = e.get("enabled") and cfgmod.effective_mode(cfg, e) == "enforce"
    act = _ACTION.get(e.get("action", "exit"), 1)
    return (1 if on else 0), act, int(e.get("interval_ms", 0) or 0)


def generate_gen_header(cfg: dict[str, Any], path: str) -> dict[str, Any]:
    dbg, dbg_act, interval = _enabled_enforce(cfg, "win.runtime.debugger_poll")
    hbp, hbp_act, _ = _enabled_enforce(cfg, "win.runtime.hardware_bp_poll")
    si, si_act, _ = _enabled_enforce(cfg, "win.runtime.self_integrity")
    wd, wd_act, _ = _enabled_enforce(cfg, "win.runtime.thread_watchdog")
    interval = interval or 1500
    exit_code = int(cfg.get("packer", {}).get("decoy_exit", 1) or 1)

    L = ["/* Generado por DRM-Forge (genlib-win). NO EDITAR. */",
         "#ifndef DRMRT_WIN_GEN_H", "#define DRMRT_WIN_GEN_H",
         f"#define DRMRT_INTERVAL_MS {interval}",
         f"#define DRMRT_EXIT_CODE {exit_code}",
         f"#define DRMRT_INTEGRITY_BYTES 4096",
         f"#define DRMRT_DEBUGGER_POLL {dbg}",
         f"#define DRMRT_DEBUGGER_ACTION {dbg_act}",
         f"#define DRMRT_HARDWARE_BP_POLL {hbp}",
         f"#define DRMRT_HARDWARE_BP_ACTION {hbp_act}",
         f"#define DRMRT_SELF_INTEGRITY {si}",
         f"#define DRMRT_SELF_INTEGRITY_ACTION {si_act}",
         f"#define DRMRT_THREAD_WATCHDOG {wd}",
         f"#define DRMRT_THREAD_WATCHDOG_ACTION {wd_act}",
         "#endif", ""]
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(L))
    return {"debugger_poll": dbg, "hardware_bp_poll": hbp,
            "self_integrity": si, "thread_watchdog": wd, "interval_ms": interval}


def genlib_win(cfg: dict[str, Any], out_lib: str, build_dir: str,
               log: BuildLogger, out_include_dir: str) -> dict[str, Any]:
    cc = cfg.get("windows", {}).get("cc", "x86_64-w64-mingw32-gcc")
    ar = cc.replace("-gcc", "-ar")
    os.makedirs(build_dir, exist_ok=True)
    info: dict[str, Any] = {}

    with log.stage("genlib-win", "generar configuración del runtime") as st:
        gen_h = os.path.join(build_dir, "drmrt_win_gen.h")
        info.update(generate_gen_header(cfg, gen_h))
        active = [k for k in ("debugger_poll", "hardware_bp_poll",
                              "self_integrity", "thread_watchdog") if info.get(k)]
        st.ok(f"módulos activos: {', '.join(active) or '(ninguno)'} · "
              f"intervalo={info['interval_ms']}ms")

    srcs = [os.path.join(WINSTUB_DIR, s) for s in
            ("win_antidebug.c", "win_resolve.c", "win_obf.c")]
    srcs.append(os.path.join(RT_DIR, "src", "drmrt_win.c"))
    incs = ["-I", WINSTUB_DIR, "-I", os.path.join(RT_DIR, "include"), "-I", build_dir]

    with log.stage("genlib-win", "cross-compilar objetos (mingw)") as st:
        objs = []
        for s in srcs:
            o = os.path.join(build_dir, os.path.basename(s)[:-2] + ".o")
            toolchain.run([cc, "-O2", "-ffunction-sections", "-fdata-sections",
                           *incs, "-c", s, "-o", o])
            objs.append(o)
        st.ok(f"{len(objs)} objetos compilados")

    with log.stage("genlib-win", "empaquetar archivo estático") as st:
        if os.path.exists(out_lib):
            os.remove(out_lib)
        toolchain.run([ar, "rcs", out_lib, *objs])
        shutil.copy2(os.path.join(RT_DIR, "include", "drmrt_win.h"),
                     os.path.join(out_include_dir, "drmrt_win.h"))
        st.ok(f"{out_lib} ({os.path.getsize(out_lib)} bytes) + drmrt_win.h")
    info["lib"] = out_lib
    return info
