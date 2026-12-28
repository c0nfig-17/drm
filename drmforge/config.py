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
]

CATALOG_BY_ID = {c.id: c for c in CATALOG}


# --------------------------------------------------------------------------
# Configuración por defecto y carga
# --------------------------------------------------------------------------
def default_config(project: str = "mi-proyecto") -> dict[str, Any]:
    return {
        "version": CONFIG_VERSION,
        "project": project,
        "defaults": {"mode": "enforce"},
        "output": {"suffix": ".protected"},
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


def enabled_controls(cfg: dict[str, Any], component: str | None = None) -> list[tuple[Control, dict]]:
    """Lista de (Control, entry) activados, opcionalmente filtrada por componente."""
    out = []
    for cid, entry in cfg.get("controls", {}).items():
        ctrl = CATALOG_BY_ID.get(cid)
        if not ctrl or not entry.get("enabled"):
            continue
        if component and ctrl.component != component:
            continue
        out.append((ctrl, entry))
    return out


def effective_mode(cfg: dict[str, Any], entry: dict[str, Any]) -> str:
    """Modo efectivo de un control: su mode, o el default global."""
    return entry.get("mode") or cfg.get("defaults", {}).get("mode", "enforce")


def catalog_public() -> list[dict[str, Any]]:
    return [c.to_public() for c in CATALOG]
