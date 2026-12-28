"""Capa núcleo: empaquetado (packer).

Cifra el binario de entrada, genera el loader stub con la configuración
elegida y compila el binario protegido. El payload cifrado se empotra con
objcopy (sin arrays C gigantes) y se ejecuta en runtime desde memoria.
"""
from __future__ import annotations

import hashlib
import os
from typing import Any

from .. import config as cfgmod
from .. import crypto, toolchain
from ..logging_util import BuildLogger

STUB_DIR = os.path.normpath(os.path.join(os.path.dirname(__file__), "..", "stub"))

STUB_SOURCES = [
    "loader.c", "drmf_common.c", "antidebug.c",
    "sha256.c", "chacha20.c", "drmf_log.c",
]

# id de control -> nombre del enum C
_MODULE_ENUM = {
    "packer.anti_debug.ptrace_self":  "DRMF_MOD_PTRACE_SELF",
    "packer.anti_debug.tracerpid":    "DRMF_MOD_TRACERPID",
    "packer.anti_debug.timing_rdtsc": "DRMF_MOD_TIMING_RDTSC",
    "packer.anti_debug.parent_check": "DRMF_MOD_PARENT",
    "packer.anti_debug.env_ldpreload": "DRMF_MOD_LDPRELOAD",
}
_MODE_ENUM = {"audit": "DRMF_MODE_AUDIT", "enforce": "DRMF_MODE_ENFORCE"}
_ACTION_ENUM = {"refuse": "DRMF_ACT_REFUSE", "exit": "DRMF_ACT_EXIT",
                "delayed": "DRMF_ACT_DELAYED"}
_SINK_ENUM = {"none": 0, "stderr": 1, "file": 2}
_LEVEL_ENUM = {"debug": 0, "info": 1, "warn": 2, "error": 3}


def _c_bytes(data: bytes) -> str:
    return ", ".join(f"0x{b:02x}" for b in data)


def _c_string(s: str) -> str:
    return s.replace("\\", "\\\\").replace('"', '\\"')


def generate_gen_header(cfg: dict[str, Any], nonce: bytes, payload_sha: bytes,
                        key: bytes, path: str) -> dict[str, Any]:
    """Escribe drmf_gen.h. Devuelve metadatos (p.ej. clave hex si estrategia env)."""
    packer = cfg["packer"]
    strategy = packer["key_strategy"]
    project = cfg.get("project", "")
    decoy = int(packer.get("decoy_exit", 1))
    default_mode = 1 if cfg.get("defaults", {}).get("mode") == "enforce" else 0

    rt = cfg["log"]["runtime"]
    if not rt.get("enabled", True):
        sink = 0
    else:
        sink = _SINK_ENUM.get(rt.get("sink", "stderr"), 1)
    level = _LEVEL_ENUM.get(rt.get("level", "info"), 1)
    log_path = rt.get("path", "") or ""
    silent = (sink == 0)
    # En modo silencioso no embebemos el nombre del proyecto: evitaría que
    # `strings` sobre el binario protegido revele a quién pertenece.
    embedded_project = "" if silent else project

    # controles anti-debug activos del stub
    rows = []
    for ctrl, entry in cfgmod.enabled_controls(cfg, component=cfgmod.COMP_STUB):
        if ctrl.id not in _MODULE_ENUM:
            continue  # integrity_payload se trata aparte
        mode = cfgmod.effective_mode(cfg, entry)
        action = entry.get("action", "refuse")
        param = int(entry.get("interval_ms", 0) or 0)  # no usado por stub, 0
        rows.append((ctrl.id, _MODULE_ENUM[ctrl.id], _MODE_ENUM[mode],
                     _ACTION_ENUM.get(action, "DRMF_ACT_REFUSE"), param))

    # control de integridad del payload
    integ = cfg["controls"].get("packer.integrity_payload", {})
    integ_enabled = 1 if integ.get("enabled", True) else 0
    integ_mode = 1 if cfgmod.effective_mode(cfg, integ) == "enforce" else 0
    integ_action = {"refuse": 0, "exit": 1}.get(integ.get("action", "refuse"), 0)

    lines = []
    lines.append("/* Generado por DRM-Forge. NO EDITAR. */")
    lines.append("#ifndef DRMF_GEN_H")
    lines.append("#define DRMF_GEN_H")
    lines.append('#include "drmf_common.h"')
    lines.append("")
    lines.append(f'#define DRMF_PROJECT "{_c_string(embedded_project)}"')
    lines.append("#define DRMF_CONTAINER_FORMAT 1")
    lines.append(f"#define DRMF_KEY_STRATEGY {1 if strategy == 'env' else 0}")
    lines.append(f'#define DRMF_KEY_ENV_VAR "{_c_string(packer.get("key_env_var", "DRMF_KEY"))}"')
    lines.append(f"#define DRMF_DEFAULT_MODE {default_mode}")
    lines.append(f"#define DRMF_DECOY_EXIT {decoy}")
    lines.append("")
    lines.append(f"#define DRMF_LOG_SINK {sink}")
    lines.append(f'#define DRMF_LOG_PATH "{_c_string(log_path)}"')
    lines.append(f"#define DRMF_LOG_LEVEL {level}")
    lines.append("")
    lines.append(f"static const unsigned char DRMF_NONCE[12] = {{ {_c_bytes(nonce)} }};")
    lines.append(f"static const unsigned char DRMF_PAYLOAD_SHA256[32] = {{ {_c_bytes(payload_sha)} }};")
    lines.append("")

    key_hex = None
    if strategy == "env":
        key_hex = key.hex()
        # no se embebe la clave
    else:
        mask = crypto.random_key()
        obf = bytes(k ^ m for k, m in zip(key, mask))
        lines.append(f"static const unsigned char DRMF_KEY_OBF[32] = {{ {_c_bytes(obf)} }};")
        lines.append(f"static const unsigned char DRMF_KEY_MASK[32] = {{ {_c_bytes(mask)} }};")
        lines.append("")

    lines.append(f"#define DRMF_INTEGRITY_ENABLED {integ_enabled}")
    lines.append(f"#define DRMF_INTEGRITY_MODE {integ_mode}")
    lines.append(f"#define DRMF_INTEGRITY_ACTION {integ_action}")
    lines.append("")

    lines.append("static const drmf_control_t DRMF_STUB_CONTROLS[] = {")
    if rows:
        for _cid, mod, mode, act, param in rows:
            lines.append(f"    {{ {mod}, {mode}, {act}, {param} }},")
    else:
        lines.append("    { 0, 0, 0, 0 }, /* placeholder; N=0 */")
    lines.append("};")
    lines.append(f"#define DRMF_STUB_CONTROLS_N {len(rows)}")
    lines.append("")
    lines.append("extern const unsigned char _binary_payload_bin_start[];")
    lines.append("extern const unsigned char _binary_payload_bin_end[];")
    lines.append("")
    lines.append("#endif /* DRMF_GEN_H */")

    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")

    return {"key_hex": key_hex, "n_stub_controls": len(rows),
            "control_ids": [r[0] for r in rows], "silent": silent}


def pack(input_path: str, output_path: str, cfg: dict[str, Any],
         log: BuildLogger, build_dir: str) -> dict[str, Any]:
    info: dict[str, Any] = {}
    cc = toolchain.pick_cc()

    with log.stage("pack", "leer binario de entrada") as st:
        with open(input_path, "rb") as fh:
            plaintext = fh.read()
        if plaintext[:4] != b"\x7fELF":
            st.warn(f"la entrada no parece un ELF (magic={plaintext[:4]!r})")
        else:
            st.ok(f"{len(plaintext)} bytes leídos")

    # cifrado
    with log.stage("pack", "cifrar payload (ChaCha20)") as st:
        key = crypto.random_key()
        nonce = crypto.random_nonce()
        ciphertext = crypto.chacha20_xor(key, nonce, plaintext)
        payload_sha = hashlib.sha256(ciphertext).digest()
        payload_bin = os.path.join(build_dir, "payload.bin")
        with open(payload_bin, "wb") as fh:
            fh.write(ciphertext)
        st.ok(f"{len(ciphertext)} bytes cifrados, sha256={payload_sha.hex()[:16]}…")

    # objcopy -> payload.o
    with log.stage("pack", "empotrar payload (objcopy)") as st:
        payload_o = os.path.join(build_dir, "payload.o")
        toolchain.objcopy_binary_to_object(payload_bin, payload_o)
        st.ok("payload.o generado (_binary_payload_bin_*)")

    # drmf_gen.h
    with log.stage("pack", "generar configuración del loader") as st:
        gen_h = os.path.join(build_dir, "drmf_gen.h")
        gen_info = generate_gen_header(cfg, nonce, payload_sha, key, gen_h)
        info.update(gen_info)
        detail = f"{gen_info['n_stub_controls']} controles anti-debug en el loader"
        if gen_info.get("key_hex"):
            detail += " · estrategia de clave=env (clave NO embebida)"
        st.ok(detail)

    # compilar el loader
    with log.stage("pack", "compilar loader protegido") as st:
        srcs = [os.path.join(STUB_DIR, s) for s in STUB_SOURCES]
        cmd = [cc, "-O2", "-fno-asynchronous-unwind-tables",
               "-ffunction-sections", "-fdata-sections", "-Wl,--gc-sections",
               "-I", STUB_DIR, "-I", build_dir]
        if info.get("silent"):
            cmd.append("-DDRMF_SILENT")  # elimina código y literales de log
        cmd += [*srcs, payload_o, "-o", output_path]
        res = toolchain.run(cmd)
        out_size = os.path.getsize(output_path)
        warn = "con avisos del compilador" if res.stderr.strip() else ""
        st.ok(f"binario protegido: {out_size} bytes {warn}".strip())
        info["output_size"] = out_size
        info["input_size"] = len(plaintext)

    return info
