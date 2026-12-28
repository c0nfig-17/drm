"""Capa núcleo Windows: empaquetado de un PE (.exe / .bin que sea PE).

Cifra el binario con ChaCha20-Poly1305 (AEAD autenticado), empotra el payload
cifrado con el objcopy de mingw y compila el loader Windows (anti-debug con
APIs resueltas por hash, ejecución en memoria o vía fichero temporal).

Validación: aquí se puede cross-compilar e inspeccionar el PE, pero NO
ejecutarlo (sin Windows). La lógica portable (AEAD, hashes) está probada en
Linux; el comportamiento específico de Windows debe validarse en Windows real.
"""
from __future__ import annotations

import os
from typing import Any

from .. import config as cfgmod
from .. import crypto, toolchain
from ..logging_util import BuildLogger

WINSTUB_DIR = os.path.normpath(os.path.join(os.path.dirname(__file__), "..", "winstub"))
STUB_DIR = os.path.normpath(os.path.join(os.path.dirname(__file__), "..", "stub"))

# Núcleo (siempre). win_common.c/win_log.c solo aportan los nombres de módulo y
# el logging: en modo silencioso NO se compilan, así ningún literal con el id de
# las técnicas (p.ej. "win.anti_debug.isdebuggerpresent") queda en el binario
# (el gc-sections de mingw/PE no los elimina de forma fiable como en ELF).
WINSTUB_SOURCES = [
    "win_loader.c", "win_antidebug.c", "win_resolve.c", "win_obf.c", "win_exec.c",
]
WINSTUB_LOG_SOURCES = ["win_common.c", "win_log.c"]
CRYPTO_SOURCES = ["chacha20.c", "poly1305.c", "aead.c"]

# AAD fija del contenedor (autentica el formato; NO depende del proyecto, para
# no filtrar su nombre ni siquiera en modo silencioso).
CONTAINER_AAD = b"DRMFW1"

_SINK_ENUM = {"none": 0, "stderr": 1, "file": 2, "debug": 3}
_LEVEL_ENUM = {"debug": 0, "info": 1, "warn": 2, "error": 3}
_RUN_MODE_ENUM = {"tempfile": 0, "memory": 1, "memory_then_tempfile": 2}
_MODE_ENUM = {"audit": 0, "enforce": 1}
_ACTION_ENUM = {"refuse": 0, "exit": 1, "delayed": 2}


def _c_bytes(data: bytes) -> str:
    return ", ".join(f"0x{b:02x}" for b in data)


def _c_string(s: str) -> str:
    return s.replace("\\", "\\\\").replace('"', '\\"')


def is_pe(data: bytes) -> bool:
    if len(data) < 0x40 or data[:2] != b"MZ":
        return False
    e_lfanew = int.from_bytes(data[0x3C:0x40], "little")
    return (len(data) >= e_lfanew + 4
            and data[e_lfanew:e_lfanew + 4] == b"PE\x00\x00")


def generate_win_gen_header(cfg: dict[str, Any], nonce: bytes, tag: bytes,
                            key: bytes, path: str) -> dict[str, Any]:
    project = cfg.get("project", "")
    rt = cfg["log"]["runtime"]
    sink = 0 if not rt.get("enabled", True) else _SINK_ENUM.get(rt.get("sink", "stderr"), 1)
    level = _LEVEL_ENUM.get(rt.get("level", "info"), 1)
    log_path = rt.get("path", "") or ""
    silent = (sink == 0)
    embedded_project = "" if silent else project

    run_mode = _RUN_MODE_ENUM.get(cfg.get("windows", {}).get("run_mode", "tempfile"), 0)

    # controles anti-debug activos del loader (los que tienen WMOD y acción)
    rows = []
    for ctrl, entry in cfgmod.enabled_controls(cfg, cfgmod.COMP_WIN_STUB,
                                               platform=cfgmod.PLAT_WINDOWS):
        if ctrl.win_module <= 0 or not ctrl.supports_action:
            continue  # integrity_payload (AEAD) es inherente
        mode = _MODE_ENUM[cfgmod.effective_mode(cfg, entry)]
        action = _ACTION_ENUM.get(entry.get("action", "refuse"), 0)
        rows.append((ctrl.id, ctrl.win_module, mode, action))

    mask = crypto.random_key()
    obf = bytes(k ^ m for k, m in zip(key, mask))

    L = ["/* Generado por DRM-Forge (Windows). NO EDITAR. */",
         "#ifndef DRMF_WIN_GEN_H", "#define DRMF_WIN_GEN_H",
         '#include "win_common.h"', ""]
    if silent:
        L.append("#define DRMF_SILENT 1")
    L += [f'#define DRMF_PROJECT "{_c_string(embedded_project)}"',
          f"#define DRMF_RUN_MODE {run_mode}",
          f"#define DRMF_LOG_SINK {sink}",
          f'#define DRMF_LOG_PATH "{_c_string(log_path)}"',
          f"#define DRMF_LOG_LEVEL {level}", ""]
    L += [f"static const unsigned char DRMF_NONCE[12] = {{ {_c_bytes(nonce)} }};",
          f"static const unsigned char DRMF_TAG[16] = {{ {_c_bytes(tag)} }};",
          f"static const unsigned char DRMF_AAD[{len(CONTAINER_AAD)}] = {{ {_c_bytes(CONTAINER_AAD)} }};",
          f"#define DRMF_AAD_LEN {len(CONTAINER_AAD)}",
          f"static const unsigned char DRMF_KEY_OBF[32] = {{ {_c_bytes(obf)} }};",
          f"static const unsigned char DRMF_KEY_MASK[32] = {{ {_c_bytes(mask)} }};", ""]
    L.append("static const win_control_t DRMF_WIN_CONTROLS[] = {")
    if rows:
        for _cid, mod, mode, act in rows:
            L.append(f"    {{ {mod}, {mode}, {act}, 0 }},")
    else:
        L.append("    { 0, 0, 0, 0 },")
    L.append("};")
    L.append(f"#define DRMF_WIN_CONTROLS_N {len(rows)}")
    L += ["", "#endif /* DRMF_WIN_GEN_H */"]

    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(L) + "\n")
    return {"n_controls": len(rows), "control_ids": [r[0] for r in rows],
            "silent": silent, "run_mode": run_mode}


def pack_windows(input_path: str, output_path: str, cfg: dict[str, Any],
                 log: BuildLogger, build_dir: str) -> dict[str, Any]:
    info: dict[str, Any] = {}
    cc = cfg.get("windows", {}).get("cc", "x86_64-w64-mingw32-gcc")
    objcopy = cc.replace("-gcc", "-objcopy")
    strip_enabled = cfg["controls"].get("win.post.strip", {}).get("enabled", True)

    with log.stage("pack-win", "leer binario de entrada") as st:
        with open(input_path, "rb") as fh:
            plaintext = fh.read()
        if is_pe(plaintext):
            st.ok(f"{len(plaintext)} bytes · PE detectado (se empaqueta como auto-ejecutable)")
            info["payload_kind"] = "pe"
        elif plaintext[:2] == b"MZ":
            st.warn(f"{len(plaintext)} bytes · cabecera MZ pero PE no válido")
            info["payload_kind"] = "pe?"
        else:
            raise toolchain.ToolchainError(
                "la entrada no es un PE. El empaquetado auto-ejecutable solo "
                "admite .exe/.bin que sean PE. Para proteger un blob de datos "
                "usa el modo 'data-asset' (drm protect-data), no un runner.")

    with log.stage("pack-win", "cifrar payload (ChaCha20-Poly1305)") as st:
        key = crypto.random_key()
        nonce = crypto.random_nonce()
        ciphertext, tag = crypto.aead_encrypt(key, nonce, plaintext, CONTAINER_AAD)
        payload_bin = os.path.join(build_dir, "payload.bin")
        with open(payload_bin, "wb") as fh:
            fh.write(ciphertext)
        st.ok(f"{len(ciphertext)} bytes cifrados · tag={tag.hex()[:16]}… (AEAD)")

    with log.stage("pack-win", "empotrar payload (objcopy mingw)") as st:
        payload_o = os.path.join(build_dir, "payload.o")
        toolchain.objcopy_binary_to_object_win(payload_bin, payload_o, objcopy)
        st.ok("payload.o PE/COFF generado (_binary_payload_bin_*)")

    with log.stage("pack-win", "generar configuración del loader") as st:
        gen_h = os.path.join(build_dir, "win_gen.h")
        gen_info = generate_win_gen_header(cfg, nonce, tag, key, gen_h)
        info.update(gen_info)
        modes = ["tempfile", "memory", "memory_then_tempfile"]
        st.ok(f"{gen_info['n_controls']} chequeos anti-debug · ejecución="
              f"{modes[gen_info['run_mode']]}"
              + (" · silencioso" if gen_info["silent"] else ""))

    with log.stage("pack-win", "cross-compilar loader protegido (mingw)") as st:
        srcs = [os.path.join(WINSTUB_DIR, s) for s in WINSTUB_SOURCES]
        if not gen_info["silent"]:
            srcs += [os.path.join(WINSTUB_DIR, s) for s in WINSTUB_LOG_SOURCES]
        srcs += [os.path.join(STUB_DIR, s) for s in CRYPTO_SOURCES]
        cmd = [cc, "-O2", "-mconsole",
               "-ffunction-sections", "-fdata-sections", "-Wl,--gc-sections",
               "-Wl,--no-insert-timestamp", "-static-libgcc",
               "-I", WINSTUB_DIR, "-I", STUB_DIR, "-I", build_dir]
        if gen_info["silent"]:
            cmd.append("-DDRMF_SILENT")
        if strip_enabled:
            cmd.append("-s")
        cmd += [*srcs, payload_o, "-o", output_path]
        res = toolchain.run(cmd)
        out_size = os.path.getsize(output_path)
        warn = "con avisos" if res.stderr.strip() else ""
        st.ok(f"PE protegido: {out_size} bytes {warn}".strip())
        info["output_size"] = out_size
        info["input_size"] = len(plaintext)

    return info
