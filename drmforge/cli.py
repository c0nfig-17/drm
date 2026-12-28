"""Interfaz de línea de comandos de DRM-Forge.

Subcomandos:
  init      genera un drm.yaml con valores por defecto
  catalog   lista los controles disponibles (para el CI o para elegir)
  doctor    comprueba que la toolchain está disponible
  protect   aplica el pipeline a un binario compilado -> binario protegido
  verify    inspecciona un binario protegido (fugas de strings, ejecución)
  panel     lanza el panel web local
"""
from __future__ import annotations

import argparse
import os
import subprocess
import sys

from . import config as cfgmod
from . import toolchain
from .logging_util import BuildLogger
from .version import NAME, __version__


def _c(s: str, code: str) -> str:
    return f"\033[{code}m{s}\033[0m" if sys.stderr.isatty() else s


# --------------------------------------------------------------------------
def cmd_init(args: argparse.Namespace) -> int:
    cfg = cfgmod.default_config(args.project)
    if os.path.exists(args.output) and not args.force:
        print(f"ya existe {args.output} (usa --force para sobrescribir)",
              file=sys.stderr)
        return 1
    cfgmod.dump_config(cfg, args.output)
    print(f"escrito {args.output} (proyecto: {args.project})")
    print("edítalo o usa 'drm panel' para elegir controles visualmente.")
    return 0


def cmd_catalog(args: argparse.Namespace) -> int:
    groups: dict[str, list] = {}
    for c in cfgmod.CATALOG:
        groups.setdefault(c.group, []).append(c)
    for group, ctrls in groups.items():
        print(_c(f"\n== {group} ==", "1"))
        for c in ctrls:
            d = c.default_entry()
            flags = []
            if c.supports_mode:
                flags.append(f"modo={d.get('mode')}")
            if c.supports_action:
                flags.append(f"accion={d.get('action')}")
            onoff = _c("ON ", "32") if c.default_enabled else _c("off", "90")
            risk = {"bajo": "32", "medio": "33", "alto": "31"}.get(c.risk, "0")
            print(f"  [{onoff}] {c.id}")
            print(f"        {c.title} · riesgo:{_c(c.risk, risk)} "
                  f"{' '.join(flags)}")
            if args.verbose:
                print(f"        {c.desc}")
                if c.notes:
                    print(_c(f"        nota: {c.notes}", "90"))
    return 0


def cmd_doctor(args: argparse.Namespace) -> int:
    print(f"{NAME} {__version__} — diagnóstico de entorno\n")
    ok = True
    tools = {
        "compilador C": toolchain.pick_cc() if toolchain.have("gcc") or
        toolchain.have("clang") or toolchain.have("cc") else None,
        "objcopy": "objcopy" if toolchain.have("objcopy") else None,
        "strip": "strip" if toolchain.have("strip") else None,
    }
    for label, val in tools.items():
        if val:
            print(f"  {_c('OK', '32')}  {label}: {val}")
        else:
            ok = False
            crit = label in ("compilador C", "objcopy")
            tag = _c("FALTA", "31") if crit else _c("opc.", "33")
            print(f"  {tag}  {label}: no encontrado")
    print(f"  arquitectura ELF64 x86-64: "
          f"{_c('sí', '32') if toolchain.host_is_elf64_x86_64() else _c('NO (solo soportado x86-64)', '31')}")
    print()
    print("estado:", _c("listo para 'protect'", "32") if ok
          else _c("faltan herramientas críticas", "31"))
    return 0 if ok else 2


def cmd_protect(args: argparse.Namespace) -> int:
    from . import pipeline  # import diferido

    if args.config:
        cfg = cfgmod.load_config(args.config)
    else:
        cfg = cfgmod.default_config(args.project or "mi-proyecto")
    if args.project:
        cfg["project"] = args.project

    build_log_cfg = cfg.get("log", {}).get("build", {})
    log_path = args.build_log or (build_log_cfg.get("path")
                                  if build_log_cfg.get("enabled", True) else None)
    log = BuildLogger(path=log_path, console=not args.quiet,
                      project=cfg.get("project", ""))

    print(_c(f"{NAME}: protegiendo {args.input} -> {args.output}", "1"),
          file=sys.stderr)
    try:
        info = pipeline.protect(args.input, args.output, cfg, log,
                                build_dir=args.build_dir)
    except Exception as exc:  # noqa: BLE001
        log.finalize(extra_meta={"input": args.input, "output": args.output})
        print(_c(f"ERROR: {exc}", "31"), file=sys.stderr)
        return 1
    doc = log.finalize(extra_meta={"input": args.input, "output": args.output})

    if info.get("key_hex"):
        print(_c("\n*** CLAVE DE DESCIFRADO (estrategia env) ***", "33;1"),
              file=sys.stderr)
        print(f"  Debes exportar en el equipo destino:\n"
              f"    export {cfg['packer'].get('key_env_var', 'DRMF_KEY')}={info['key_hex']}",
              file=sys.stderr)
        print(_c("  (no se ha embebido en el binario)\n", "90"), file=sys.stderr)

    if log_path:
        print(f"log de build: {log_path}", file=sys.stderr)
    return 0 if doc["summary"]["ok"] else 1


def cmd_verify(args: argparse.Namespace) -> int:
    path = args.input
    if not os.path.isfile(path):
        print(f"no existe: {path}", file=sys.stderr)
        return 1
    with open(path, "rb") as fh:
        head = fh.read(4)
    is_elf = head == b"\x7fELF"
    size = os.path.getsize(path)
    print(f"fichero   : {path}")
    print(f"tamaño    : {size} bytes")
    print(f"ELF       : {_c('sí', '32') if is_elf else _c('no', '31')}")

    # fugas: marcadores de log de DRM-Forge (indican build NO silencioso)
    markers = [b"arranque", b"cediendo ejecucion", b"payload descifrado"]
    try:
        data = open(path, "rb").read()
        found = [m.decode() for m in markers if m in data]
    except OSError:
        found = []
    if found:
        print(f"logging   : {_c('visible', '33')} (marcadores: {', '.join(found)})")
        print("            -> para producción, desactiva log.runtime (modo silencioso)")
    else:
        print(f"logging   : {_c('silencioso', '32')} (sin marcadores de DRM-Forge)")

    if args.run:
        print(_c("\n-- ejecución normal --", "1"))
        r = subprocess.run([os.path.abspath(path), *args.run_args],
                           capture_output=True, text=True)
        print(f"exit={r.returncode}")
        if r.stdout:
            print(r.stdout.rstrip())
    if args.trace and toolchain.have("strace"):
        print(_c("\n-- ejecución bajo strace (debe bloquear si enforce) --", "1"))
        r = subprocess.run(["strace", "-f", "-o", "/dev/null",
                            os.path.abspath(path), *args.run_args],
                           capture_output=True, text=True)
        verdict = _c("BLOQUEADO ✓", "32") if r.returncode != 0 else _c("ejecutó (audit?)", "33")
        print(f"exit={r.returncode}  -> {verdict}")
    return 0


def cmd_genlib(args: argparse.Namespace) -> int:
    import shutil
    import tempfile
    from .layers import runtime_lib

    if args.config:
        cfg = cfgmod.load_config(args.config)
    else:
        cfg = cfgmod.default_config(args.project or "mi-proyecto")
    if args.project:
        cfg["project"] = args.project

    log = BuildLogger(path=args.build_log, console=not args.quiet,
                      project=cfg.get("project", ""))
    tmp = args.build_dir or tempfile.mkdtemp(prefix="drmf_rt_")
    os.makedirs(tmp, exist_ok=True)
    inc_dir = args.include_dir or os.path.dirname(os.path.abspath(args.output)) or "."
    print(_c(f"{NAME}: generando libdrmrt -> {args.output}", "1"), file=sys.stderr)
    try:
        runtime_lib.genlib(cfg, args.output, tmp, log, out_include_dir=inc_dir)
    except Exception as exc:  # noqa: BLE001
        log.finalize()
        print(_c(f"ERROR: {exc}", "31"), file=sys.stderr)
        return 1
    finally:
        if not args.build_dir:
            shutil.rmtree(tmp, ignore_errors=True)
    doc = log.finalize()
    out_dir = os.path.dirname(os.path.abspath(args.output)) or "."
    name = os.path.basename(args.output)
    stem = name[3:-2] if name.startswith("lib") and name.endswith(".a") else name
    print(_c("\nenlaza tu aplicación de UNA de estas formas:", "1"), file=sys.stderr)
    print(_c("  (recomendado) fuerza la inclusión del motor con --whole-archive:", "90"),
          file=sys.stderr)
    print(f"    gcc miapp.c -I{inc_dir} -Wl,--whole-archive -L{out_dir} "
          f"-l{stem} -Wl,--no-whole-archive -lpthread -o miapp", file=sys.stderr)
    print(_c("  o llama a drm_rt_init() al inicio de main() y enlaza normal:", "90"),
          file=sys.stderr)
    print(f"    gcc miapp.c -I{inc_dir} -L{out_dir} -l{stem} -lpthread -o miapp",
          file=sys.stderr)
    print(_c("  (sin una de las dos, el enlazador puede descartar el motor "
             "silenciosamente)", "33"), file=sys.stderr)
    return 0 if doc["summary"]["ok"] else 1


def cmd_panel(args: argparse.Namespace) -> int:
    from .panel import server
    return server.serve(host=args.host, port=args.port,
                        config_path=args.config, open_browser=not args.no_browser)


# --------------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="drm", description=f"{NAME} {__version__} — protección de binarios C/ELF")
    p.add_argument("--version", action="version", version=f"{NAME} {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    pi = sub.add_parser("init", help="genera un drm.yaml por defecto")
    pi.add_argument("-o", "--output", default="drm.yaml")
    pi.add_argument("--project", default="mi-proyecto")
    pi.add_argument("--force", action="store_true")
    pi.set_defaults(func=cmd_init)

    pc = sub.add_parser("catalog", help="lista los controles disponibles")
    pc.add_argument("-v", "--verbose", action="store_true")
    pc.set_defaults(func=cmd_catalog)

    pd = sub.add_parser("doctor", help="comprueba la toolchain")
    pd.set_defaults(func=cmd_doctor)

    pp = sub.add_parser("protect", help="protege un binario compilado")
    pp.add_argument("-i", "--input", required=True)
    pp.add_argument("-o", "--output", required=True)
    pp.add_argument("-c", "--config", help="drm.yaml (por defecto: valores internos)")
    pp.add_argument("--project")
    pp.add_argument("--build-dir", help="directorio de build (por defecto: temporal)")
    pp.add_argument("--build-log", help="ruta del log de build (JSON)")
    pp.add_argument("-q", "--quiet", action="store_true")
    pp.set_defaults(func=cmd_protect)

    pv = sub.add_parser("verify", help="inspecciona un binario protegido")
    pv.add_argument("-i", "--input", required=True)
    pv.add_argument("--run", action="store_true", help="ejecútalo una vez")
    pv.add_argument("--trace", action="store_true", help="ejecútalo bajo strace")
    pv.add_argument("run_args", nargs="*", help="argumentos para --run/--trace")
    pv.set_defaults(func=cmd_verify)

    pg = sub.add_parser("genlib", help="genera libdrmrt.a (protección continua)")
    pg.add_argument("-o", "--output", default="libdrmrt.a")
    pg.add_argument("-c", "--config", help="drm.yaml")
    pg.add_argument("--project")
    pg.add_argument("--include-dir", help="dónde copiar drmrt.h")
    pg.add_argument("--build-dir")
    pg.add_argument("--build-log")
    pg.add_argument("-q", "--quiet", action="store_true")
    pg.set_defaults(func=cmd_genlib)

    pn = sub.add_parser("panel", help="lanza el panel web local")
    pn.add_argument("--host", default="127.0.0.1")
    pn.add_argument("--port", type=int, default=8777)
    pn.add_argument("-c", "--config", default="drm.yaml",
                    help="drm.yaml a leer/guardar desde el panel")
    pn.add_argument("--no-browser", action="store_true")
    pn.set_defaults(func=cmd_panel)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
