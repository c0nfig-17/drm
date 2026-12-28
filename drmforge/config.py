"""Catálogo de controles y manejo de configuración de DRM-Forge.

El CATÁLOGO es la fuente única de verdad: describe cada control (qué hace,
qué componente lo implementa, riesgo de compatibilidad, parámetros, modos y
acciones válidas). De aquí beben:
  - la validación del drm.yaml,
  - la generación del loader stub en C,
  - la construcción de libdrmrt,
  - el panel web (que pinta exactamente esta lista).

El drm.yaml tiene una sección `controls` PLANA (id -> opciones), lo que hace
trivial togglear controles individualmente ("elegir controles por si unos
fallan y otros no") y recorrerlos al generar código.
"""
from __future__ import annotations

import copy
from dataclasses import dataclass, field
from typing import Any

import yaml

CONFIG_VERSION = 1

MODES = ("audit", "enforce")
# audit  = el control solo LOGEA, nunca interfiere (para validar en staging).
# enforce = el control actúa según su `action`.

ACTIONS = ("refuse", "exit", "delayed")
# refuse  = (solo stub) no descifrar el payload; salir con código controlado.
# exit    = terminar el proceso de inmediato.
# delayed = seguir, pero degradar/sabotear más tarde (desacopla causa y efecto).

RISK_LOW, RISK_MED, RISK_HIGH = "bajo", "medio", "alto"

# Componente que implementa el control.
COMP_STUB = "stub"        # loader del packer (pre-ejecución)
COMP_POST = "post"        # transformación del binario (build-time)
COMP_RUNTIME = "runtime"  # libdrmrt, en proceso y continuo
# Equivalentes para Windows (componentes distintos para que cada backend solo
# recorra los suyos).
COMP_WIN_STUB = "win_stub"
COMP_WIN_POST = "win_post"
COMP_WIN_RUNTIME = "win_runtime"

PLAT_LINUX = "linux"
PLAT_WINDOWS = "windows"

# Identificadores de módulo del loader Windows (DEBEN coincidir con win_common.h)
WMOD = {
    "isdebuggerpresent": 1, "peb_beingdebugged": 2, "ntglobalflag": 3,
    "checkremote": 4, "ntq_debugport": 5, "ntq_debugflags": 6,
    "ntq_debugobject": 7, "hardware_bp": 8, "timing": 9, "module_scan": 10,
    "integrity_payload": 11, "self_checksum": 12,
    "debugger_poll": 13, "self_integrity": 14, "hardware_bp_poll": 15,
    "thread_watchdog": 16,
}


@dataclass
class Param:
    key: str
    default: Any
    desc: str


@dataclass
class Control:
    id: str
    component: str
    group: str
    title: str
    desc: str
    risk: str = RISK_LOW
    notes: str = ""
    supports_mode: bool = True
    supports_action: bool = True
    actions: tuple[str, ...] = ACTIONS
    params: list[Param] = field(default_factory=list)
    default_enabled: bool = True
    default_mode: str = "enforce"
    default_action: str = "refuse"
    platform: str = PLAT_LINUX
    win_module: int = 0  # id WMOD_* para controles del loader Windows

    def default_entry(self) -> dict[str, Any]:
        entry: dict[str, Any] = {"enabled": self.default_enabled}
        if self.supports_mode:
            entry["mode"] = self.default_mode
        if self.supports_action:
            entry["action"] = self.default_action
        for p in self.params:
            entry[p.key] = p.default
        return entry

    def to_public(self) -> dict[str, Any]:
        """Representación para el panel (JSON)."""
        return {
            "id": self.id,
            "component": self.component,
            "platform": self.platform,
            "group": self.group,
            "title": self.title,
            "desc": self.desc,
            "risk": self.risk,
            "notes": self.notes,
            "supports_mode": self.supports_mode,
            "supports_action": self.supports_action,
            "actions": list(self.actions) if self.supports_action else [],
            "params": [{"key": p.key, "default": p.default, "desc": p.desc}
                       for p in self.params],
            "default": self.default_entry(),
        }


# --------------------------------------------------------------------------
# CATÁLOGO
# --------------------------------------------------------------------------
CATALOG: list[Control] = [
    # --- Anti-debug en el loader (pre-descifrado) -------------------------
    Control(
        id="packer.anti_debug.ptrace_self",
        component=COMP_STUB,
        group="Anti-debug (loader)",
        title="PTRACE_TRACEME",
        desc="El loader se auto-traza con ptrace(PTRACE_TRACEME). Si falla, "
             "ya hay un debugger adjunto (solo puede haber un tracer).",
        risk=RISK_LOW,
        notes="Muy barato y fiable. Si el propio proceso padre traza por "
              "motivos legítimos (poco común en producción), dará falso positivo.",
        actions=("refuse", "exit", "delayed"),
        default_mode="enforce", default_action="refuse",
    ),
    Control(
        id="packer.anti_debug.tracerpid",
        component=COMP_STUB,
        group="Anti-debug (loader)",
        title="TracerPid (/proc/self/status)",
        desc="Lee /proc/self/status y comprueba que TracerPid == 0. "
             "Detecta debuggers adjuntos sin consumir el 'slot' de ptrace.",
        risk=RISK_LOW,
        notes="Fiable en Linux. Se puede falsear si el atacante parchea /proc "
              "(poco común) o hookea open/read.",
        actions=("refuse", "exit", "delayed"),
        default_mode="enforce", default_action="refuse",
    ),
    Control(
        id="packer.anti_debug.timing_rdtsc",
        component=COMP_STUB,
        group="Anti-debug (loader)",
        title="Timing (RDTSC)",
        desc="Mide ciclos con RDTSC alrededor de una operación corta. Un "
             "single-step o breakpoints disparan umbrales de tiempo anómalos.",
        risk=RISK_MED,
        notes="Puede dar falsos positivos en máquinas muy cargadas, VMs o "
              "bajo scheduling agresivo. Recomendado empezar en modo audit.",
        actions=("refuse", "exit", "delayed"),
        default_enabled=False, default_mode="audit", default_action="delayed",
    ),
    Control(
        id="packer.anti_debug.parent_check",
        component=COMP_STUB,
        group="Anti-debug (loader)",
        title="Proceso padre sospechoso",
        desc="Inspecciona el nombre del proceso padre (/proc/<ppid>/comm) "
             "buscando gdb, lldb, strace, ltrace, radare2, etc.",
        risk=RISK_MED,
        notes="Heurístico y evadible (renombrar el debugger). Útil como señal "
              "adicional, no como única defensa. Empezar en audit.",
        actions=("refuse", "exit", "delayed"),
        default_mode="audit", default_action="delayed",
    ),
    Control(
        id="packer.anti_debug.env_ldpreload",
        component=COMP_STUB,
        group="Anti-debug (loader)",
        title="LD_PRELOAD / LD_AUDIT",
        desc="Detecta inyección de librerías vía LD_PRELOAD o LD_AUDIT en el "
             "entorno, técnica habitual para hookear funciones.",
        risk=RISK_MED,
        notes="OJO: algunos entornos legítimos (sanitizers, jemalloc, ciertos "
              "APM) usan LD_PRELOAD. Validar en audit antes de enforce.",
        actions=("refuse", "exit", "delayed"),
        default_mode="enforce", default_action="refuse",
    ),

    # --- Integridad del contenedor (en el loader) -------------------------
    Control(
        id="packer.integrity_payload",
        component=COMP_STUB,
        group="Integridad (loader)",
        title="Integridad del payload cifrado",
        desc="El loader verifica el SHA-256 del payload cifrado antes de "
             "descifrarlo. Detecta parcheo del binario protegido en disco.",
        risk=RISK_LOW,
        notes="Prácticamente sin coste. Muy recomendable dejarlo activo.",
        supports_mode=True, supports_action=True,
        actions=("refuse", "exit"),
        default_mode="enforce", default_action="refuse",
    ),

    # --- Transformaciones post-build --------------------------------------
    Control(
        id="post.strip",
        component=COMP_POST,
        group="Ofuscación estática (build)",
        title="Strip de símbolos y metadatos",
        desc="Elimina del binario FINAL las tablas de símbolos, info de debug, "
             "notas y comentarios del compilador. Como el payload va cifrado, "
             "esto afecta sobre todo al loader; el payload ya es opaco.",
        risk=RISK_LOW,
        notes="El payload interior va cifrado igualmente; strip limpia el "
              "envoltorio. Sin impacto en rendimiento.",
        supports_mode=False, supports_action=False,
        params=[
            Param("strip_section_headers", False,
                  "Agresivo: elimina la tabla de secciones del loader. Puede "
                  "confundir a algunas herramientas; no afecta a la ejecución."),
        ],
        default_enabled=True,
    ),

    # --- libdrmrt: protección continua en proceso -------------------------
    Control(
        id="runtime.tracerpid_poll",
        component=COMP_RUNTIME,
        group="Runtime continuo (libdrmrt)",
        title="Vigilancia periódica de debugger",
        desc="Un hilo en segundo plano revisa TracerPid cada N ms, para "
             "detectar debuggers adjuntados DESPUÉS del arranque.",
        risk=RISK_MED,
        notes="Requiere enlazar libdrmrt (recompilar con -ldrmrt). Coste de un "
              "hilo dormido. Puede interferir con herramientas de profiling.",
        actions=("exit", "delayed"),
        params=[Param("interval_ms", 1500, "Periodo de sondeo en milisegundos.")],
        default_mode="enforce", default_action="exit",
    ),
    Control(
        id="runtime.self_integrity",
        component=COMP_RUNTIME,
        group="Runtime continuo (libdrmrt)",
        title="Auto-integridad de .text en RAM",
        desc="Calcula el hash de una región de código en memoria y lo compara "
             "con el valor sellado en build. Detecta parcheo en caliente "
             "(breakpoints persistentes, hooks inline).",
        risk=RISK_HIGH,
        notes="Potente pero delicado: incompatible con código auto-modificante "
              "y puede chocar con instrumentación. Validar a fondo en audit.",
        actions=("exit", "delayed"),
        default_mode="enforce", default_action="delayed",
    ),
    Control(
        id="runtime.breakpoint_scan",
        component=COMP_RUNTIME,
        group="Runtime continuo (libdrmrt)",
        title="Escaneo de breakpoints software (0xCC)",
        desc="Busca bytes 0xCC (INT3) inyectados en su propio código, señal "
             "de breakpoints software colocados por un debugger.",
        risk=RISK_MED,
        notes="Evadible con breakpoints hardware. Señal complementaria.",
        actions=("exit", "delayed"),
        default_mode="audit", default_action="delayed",
    ),

    # ======================================================================
    # WINDOWS — loader del packer (pre-descifrado)
    # ======================================================================
    Control(
        id="win.anti_debug.isdebuggerpresent", component=COMP_WIN_STUB,
        platform=PLAT_WINDOWS, win_module=WMOD["isdebuggerpresent"],
        group="Anti-debug (loader Windows)", title="IsDebuggerPresent",
        desc="Llama a kernel32!IsDebuggerPresent (resuelta por hash, sin dejar "
             "el nombre ni en la IAT). Detecta un depurador en el propio proceso.",
        risk=RISK_LOW,
        notes="Muy barato. Un atacante puede parchear el flag del PEB; por eso "
              "se combina con la lectura directa del PEB.",
        actions=("refuse", "exit", "delayed"),
        default_mode="enforce", default_action="refuse",
    ),
    Control(
        id="win.anti_debug.peb_beingdebugged", component=COMP_WIN_STUB,
        platform=PLAT_WINDOWS, win_module=WMOD["peb_beingdebugged"],
        group="Anti-debug (loader Windows)", title="PEB.BeingDebugged (directo)",
        desc="Lee PEB->BeingDebugged directamente vía gs:[0x60], sin pasar por "
             "ninguna API (no hookeable a nivel de API).",
        risk=RISK_LOW,
        notes="Complemento de IsDebuggerPresent: si la API está hookeada para "
              "mentir, esta lectura directa sigue detectando.",
        actions=("refuse", "exit", "delayed"),
        default_mode="enforce", default_action="refuse",
    ),
    Control(
        id="win.anti_debug.ntglobalflag", component=COMP_WIN_STUB,
        platform=PLAT_WINDOWS, win_module=WMOD["ntglobalflag"],
        group="Anti-debug (loader Windows)", title="NtGlobalFlag",
        desc="Comprueba los flags de heap (0x70) en PEB->NtGlobalFlag que el "
             "cargador activa cuando el proceso nace bajo un depurador.",
        risk=RISK_LOW,
        notes="Fiable al arranque. Evadible si se lanza y luego se adjunta.",
        actions=("refuse", "exit", "delayed"),
        default_mode="enforce", default_action="refuse",
    ),
    Control(
        id="win.anti_debug.checkremotedebugger", component=COMP_WIN_STUB,
        platform=PLAT_WINDOWS, win_module=WMOD["checkremote"],
        group="Anti-debug (loader Windows)", title="CheckRemoteDebuggerPresent",
        desc="Usa CheckRemoteDebuggerPresent sobre el propio proceso (API "
             "resuelta por hash).",
        risk=RISK_LOW,
        notes="Internamente consulta ProcessDebugPort. Barato y fiable.",
        actions=("refuse", "exit", "delayed"),
        default_mode="enforce", default_action="refuse",
    ),
    Control(
        id="win.anti_debug.ntq_debugport", component=COMP_WIN_STUB,
        platform=PLAT_WINDOWS, win_module=WMOD["ntq_debugport"],
        group="Anti-debug (loader Windows)", title="NtQueryInformationProcess · DebugPort",
        desc="Consulta ProcessDebugPort (7). Un puerto != 0 indica depurador.",
        risk=RISK_LOW,
        notes="Directo a ntdll (no forwardeado). Difícil de falsear sin hookear "
              "ntdll.",
        actions=("refuse", "exit", "delayed"),
        default_mode="enforce", default_action="refuse",
    ),
    Control(
        id="win.anti_debug.ntq_debugflags", component=COMP_WIN_STUB,
        platform=PLAT_WINDOWS, win_module=WMOD["ntq_debugflags"],
        group="Anti-debug (loader Windows)", title="NtQueryInformationProcess · DebugFlags",
        desc="Consulta ProcessDebugFlags (0x1f). Valor 0 indica depurador.",
        risk=RISK_LOW, notes="Complementa a DebugPort y DebugObjectHandle.",
        actions=("refuse", "exit", "delayed"),
        default_mode="enforce", default_action="refuse",
    ),
    Control(
        id="win.anti_debug.ntq_debugobject", component=COMP_WIN_STUB,
        platform=PLAT_WINDOWS, win_module=WMOD["ntq_debugobject"],
        group="Anti-debug (loader Windows)", title="NtQueryInformationProcess · DebugObjectHandle",
        desc="Consulta ProcessDebugObjectHandle (0x1e). Un handle != 0 indica "
             "un objeto de depuración asociado.",
        risk=RISK_LOW, notes="De las señales más fiables en Windows moderno.",
        actions=("refuse", "exit", "delayed"),
        default_mode="enforce", default_action="refuse",
    ),
    Control(
        id="win.anti_debug.hardware_bp", component=COMP_WIN_STUB,
        platform=PLAT_WINDOWS, win_module=WMOD["hardware_bp"],
        group="Anti-debug (loader Windows)", title="Breakpoints hardware (DR0-DR7)",
        desc="Lee el contexto del hilo (NtGetContextThread) y comprueba los "
             "registros de depuración DR0-DR3/DR7.",
        risk=RISK_MED,
        notes="Detecta breakpoints hardware que el escaneo de 0xCC no ve. Sin "
              "falsos positivos razonables.",
        actions=("refuse", "exit", "delayed"),
        default_mode="enforce", default_action="refuse",
    ),
    Control(
        id="win.anti_debug.timing_rdtsc", component=COMP_WIN_STUB,
        platform=PLAT_WINDOWS, win_module=WMOD["timing"],
        group="Anti-debug (loader Windows)", title="Timing (RDTSC)",
        desc="Toma el mínimo de varias lecturas RDTSC consecutivas; un "
             "single-step dispara el umbral.",
        risk=RISK_MED,
        notes="Puede dar falsos positivos bajo mucha carga. Empezar en audit.",
        actions=("refuse", "exit", "delayed"),
        default_enabled=False, default_mode="audit", default_action="delayed",
    ),
    Control(
        id="win.anti_debug.module_scan", component=COMP_WIN_STUB,
        platform=PLAT_WINDOWS, win_module=WMOD["module_scan"],
        group="Anti-debug (loader Windows)", title="Escaneo de DLLs de instrumentación",
        desc="Recorre los módulos cargados (PEB) buscando inyecciones de "
             "instrumentación tipo Frida. El patrón va ofuscado (XOR) en el binario.",
        risk=RISK_MED,
        notes="Detecta inyección dinámica. NO es anti-VM. Señal complementaria, "
              "evadible renombrando el módulo.",
        actions=("refuse", "exit", "delayed"),
        default_mode="audit", default_action="delayed",
    ),
    Control(
        id="win.integrity_payload", component=COMP_WIN_STUB,
        platform=PLAT_WINDOWS, win_module=WMOD["integrity_payload"],
        group="Integridad (loader Windows)", title="Descifrado autenticado (AEAD)",
        desc="El payload se cifra con ChaCha20-Poly1305. El loader verifica el "
             "tag Poly1305 antes de ejecutar: clave errónea o un solo bit "
             "manipulado abortan sin ejecutar nada.",
        risk=RISK_LOW,
        notes="Inherente al contenedor (siempre activo). Sustituye al SHA-256 "
              "no autenticado con una garantía criptográfica.",
        supports_mode=False, supports_action=False,
        default_enabled=True,
    ),

    # ======================================================================
    # WINDOWS — endurecimiento en build
    # ======================================================================
    Control(
        id="win.harden.hide_imports", component=COMP_WIN_POST,
        platform=PLAT_WINDOWS,
        group="Endurecimiento estático (Windows)", title="Resolución de APIs por hash",
        desc="El loader resuelve ntdll/kernel32 recorriendo el PEB y la tabla "
             "de exports por hash ror13, sin nombres de API ni IAT visible.",
        risk=RISK_LOW,
        notes="Siempre activo en el loader. Oculta las técnicas anti-debug a un "
              "'strings'/análisis de imports.",
        supports_mode=False, supports_action=False, default_enabled=True,
    ),
    Control(
        id="win.harden.string_encrypt", component=COMP_WIN_POST,
        platform=PLAT_WINDOWS,
        group="Endurecimiento estático (Windows)", title="Cifrado de literales",
        desc="Los literales sensibles (p.ej. el patrón de instrumentación) se "
             "almacenan XOR-ofuscados y se descifran en pila al usarse.",
        risk=RISK_LOW, notes="Evita fugas por 'strings'. Siempre activo.",
        supports_mode=False, supports_action=False, default_enabled=True,
    ),
    Control(
        id="win.post.strip", component=COMP_WIN_POST, platform=PLAT_WINDOWS,
        group="Endurecimiento estático (Windows)", title="Strip del loader",
        desc="Elimina símbolos y metadatos del loader PE final. El payload ya "
             "va cifrado.",
        risk=RISK_LOW, notes="Sin impacto en ejecución.",
        supports_mode=False, supports_action=False, default_enabled=True,
    ),

    # ======================================================================
    # WINDOWS — runtime continuo (libdrmrt-win, link-time)
    # ======================================================================
    Control(
        id="win.runtime.debugger_poll", component=COMP_WIN_RUNTIME,
        platform=PLAT_WINDOWS, win_module=WMOD["debugger_poll"],
        group="Runtime continuo (Windows)", title="Vigilancia periódica de depurador",
        desc="Un hilo revisa periódicamente las señales anti-debug para detectar "
             "un depurador adjuntado DESPUÉS del arranque.",
        risk=RISK_MED,
        notes="Requiere enlazar libdrmrt-win. Coste de un hilo dormido.",
        actions=("exit", "delayed"),
        params=[Param("interval_ms", 1500, "Periodo de sondeo (ms).")],
        default_mode="enforce", default_action="exit",
    ),
    Control(
        id="win.runtime.self_integrity", component=COMP_WIN_RUNTIME,
        platform=PLAT_WINDOWS, win_module=WMOD["self_integrity"],
        group="Runtime continuo (Windows)", title="Auto-integridad de código en RAM",
        desc="Toma una huella del código protegido al inicio y la revisa "
             "periódicamente para detectar parcheo en caliente (hooks inline).",
        risk=RISK_HIGH,
        notes="Delicado: incompatible con código auto-modificante. Validar en "
              "audit.",
        actions=("exit", "delayed"),
        default_mode="enforce", default_action="delayed",
    ),
    Control(
        id="win.runtime.hardware_bp_poll", component=COMP_WIN_RUNTIME,
        platform=PLAT_WINDOWS, win_module=WMOD["hardware_bp_poll"],
        group="Runtime continuo (Windows)", title="Vigilancia de breakpoints hardware",
        desc="Revisa periódicamente los registros DR en busca de breakpoints "
             "hardware colocados tras el arranque.",
        risk=RISK_MED, notes="Complementa el chequeo único del loader.",
        actions=("exit", "delayed"),
        default_mode="audit", default_action="delayed",
    ),
    Control(
        id="win.runtime.thread_watchdog", component=COMP_WIN_RUNTIME,
        platform=PLAT_WINDOWS, win_module=WMOD["thread_watchdog"],
        group="Runtime continuo (Windows)", title="Watchdog del hilo de protección",
        desc="Un segundo hilo comprueba que el hilo de vigilancia sigue vivo, "
             "para detectar que un atacante lo haya suspendido o matado.",
        risk=RISK_MED, notes="Defensa frente a 'matar el hilo de seguridad'.",
        actions=("exit", "delayed"),
        default_mode="audit", default_action="delayed",
    ),
]

CATALOG_BY_ID = {c.id: c for c in CATALOG}


# --------------------------------------------------------------------------
# Configuración por defecto y carga
# --------------------------------------------------------------------------
TARGETS = ("linux", "windows")
WIN_RUN_MODES = ("tempfile", "memory", "memory_then_tempfile")


def default_config(project: str = "mi-proyecto", target: str = "linux") -> dict[str, Any]:
    return {
        "version": CONFIG_VERSION,
        "project": project,
        "target": target,            # linux | windows
        "defaults": {"mode": "enforce"},
        "output": {"suffix": ".protected"},
        "windows": {
            # Cómo ejecuta el loader el payload descifrado:
            #   tempfile              -> escribe a %TEMP%, CreateProcess (fiable)
            #   memory                -> mapeo manual en memoria (sin disco)
            #   memory_then_tempfile  -> intenta memoria; si el montaje falla, temp
            "run_mode": "tempfile",
            "cc": "x86_64-w64-mingw32-gcc",
        },
        "log": {
            "build": {"enabled": True, "path": "build.drmlog.json", "console": True},
            "runtime": {
                "enabled": True,   # en producción real suele ir a 'none'
                "sink": "stderr",  # stderr | file | none
                "path": "",        # ruta si sink == file
                "level": "info",   # debug | info | warn | error
            },
        },
        "packer": {
            "enabled": True,
            "cipher": "chacha20",
            "key_strategy": "embedded",  # embedded | env (deriva de variable)
            "key_env_var": "DRMF_KEY",   # usado si key_strategy == env
            "decoy_exit": 1,             # código de salida al bloquear (señuelo)
        },
        "controls": {c.id: c.default_entry() for c in CATALOG},
    }


def _deep_merge(base: dict, over: dict) -> dict:
    out = copy.deepcopy(base)
    for k, v in over.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = copy.deepcopy(v)
    return out


def load_config(path: str) -> dict[str, Any]:
    with open(path, "r", encoding="utf-8") as fh:
        user = yaml.safe_load(fh) or {}
    cfg = _deep_merge(default_config(), user)
    # Garantiza que todo control del catálogo existe, con sus defaults.
    for c in CATALOG:
        entry = cfg["controls"].get(c.id)
        if entry is None:
            cfg["controls"][c.id] = c.default_entry()
        else:
            cfg["controls"][c.id] = _deep_merge(c.default_entry(), entry)
    return cfg


def dump_config(cfg: dict[str, Any], path: str) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        yaml.safe_dump(cfg, fh, sort_keys=False, allow_unicode=True,
                       default_flow_style=False)


def validate(cfg: dict[str, Any]) -> list[str]:
    """Devuelve una lista de problemas (vacía = ok). No lanza."""
    problems: list[str] = []
    if cfg.get("version") != CONFIG_VERSION:
        problems.append(
            f"version de config = {cfg.get('version')}, esperado {CONFIG_VERSION}")
    dmode = cfg.get("defaults", {}).get("mode")
    if dmode not in MODES:
        problems.append(f"defaults.mode invalido: {dmode!r} (usar {MODES})")

    target = cfg.get("target", "linux")
    if target not in TARGETS:
        problems.append(f"target invalido: {target!r} (usar {TARGETS})")
    rm = cfg.get("windows", {}).get("run_mode")
    if rm is not None and rm not in WIN_RUN_MODES:
        problems.append(f"windows.run_mode invalido: {rm!r} (usar {WIN_RUN_MODES})")

    cipher = cfg.get("packer", {}).get("cipher")
    if cipher not in ("chacha20",):
        problems.append(f"packer.cipher no soportado: {cipher!r}")
    ks = cfg.get("packer", {}).get("key_strategy")
    if ks not in ("embedded", "env"):
        problems.append(f"packer.key_strategy invalido: {ks!r}")

    rt = cfg.get("log", {}).get("runtime", {})
    if rt.get("sink") not in ("stderr", "file", "none"):
        problems.append(f"log.runtime.sink invalido: {rt.get('sink')!r}")

    unknown = set(cfg.get("controls", {})) - set(CATALOG_BY_ID)
    for u in sorted(unknown):
        problems.append(f"control desconocido en config: {u!r}")

    for cid, entry in cfg.get("controls", {}).items():
        ctrl = CATALOG_BY_ID.get(cid)
        if not ctrl:
            continue
        if not isinstance(entry.get("enabled"), bool):
            problems.append(f"{cid}.enabled debe ser booleano")
        if ctrl.supports_mode:
            m = entry.get("mode")
            if m not in MODES:
                problems.append(f"{cid}.mode invalido: {m!r} (usar {MODES})")
        if ctrl.supports_action:
            a = entry.get("action")
            if a not in ctrl.actions:
                problems.append(
                    f"{cid}.action invalido: {a!r} (permitidos {ctrl.actions})")
    return problems


def enabled_controls(cfg: dict[str, Any], component: str | None = None,
                     platform: str | None = None) -> list[tuple[Control, dict]]:
    """Lista de (Control, entry) activados, filtrable por componente/plataforma."""
    out = []
    for cid, entry in cfg.get("controls", {}).items():
        ctrl = CATALOG_BY_ID.get(cid)
        if not ctrl or not entry.get("enabled"):
            continue
        if component and ctrl.component != component:
            continue
        if platform and ctrl.platform != platform:
            continue
        out.append((ctrl, entry))
    return out


def effective_mode(cfg: dict[str, Any], entry: dict[str, Any]) -> str:
    """Modo efectivo de un control: su mode, o el default global."""
    return entry.get("mode") or cfg.get("defaults", {}).get("mode", "enforce")


def catalog_public(platform: str | None = None) -> list[dict[str, Any]]:
    return [c.to_public() for c in CATALOG
            if platform is None or c.platform == platform]
