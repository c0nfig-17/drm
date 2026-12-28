"""Servidor del panel web (solo biblioteca estándar, sin dependencias).

Expone una API JSON mínima sobre la que trabaja la UI estática:
  GET  /                     -> index.html
  GET  /static/<f>           -> estáticos
  GET  /api/catalog          -> catálogo de controles
  GET  /api/config           -> config actual (del fichero o por defecto)
  POST /api/config           -> valida y guarda la config
  POST /api/protect          -> ejecuta el pipeline sobre un binario
  POST /api/genlib           -> genera libdrmrt.a
  GET  /api/log?kind=&path=  -> lee un log de build (JSON) o runtime (JSONL)
  GET  /api/doctor           -> estado de la toolchain

Se enlaza solo a localhost por defecto. Pensado para uso local del
desarrollador; no es un servicio para exponer en red.
"""
from __future__ import annotations

import json
import os
import tempfile
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

from .. import config as cfgmod
from .. import toolchain
from ..logging_util import BuildLogger
from ..version import NAME, __version__

STATIC_DIR = os.path.join(os.path.dirname(__file__), "static")
_CTYPES = {".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8",
           ".css": "text/css; charset=utf-8", ".json": "application/json"}


class Handler(BaseHTTPRequestHandler):
    config_path = "drm.yaml"
    server_version = f"DRMForgePanel/{__version__}"

    # -- utilidades --------------------------------------------------------
    def _send_json(self, obj, code=200):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_file(self, path):
        if not os.path.isfile(path):
            self.send_error(404, "no encontrado")
            return
        ext = os.path.splitext(path)[1]
        with open(path, "rb") as fh:
            body = fh.read()
        self.send_response(200)
        self.send_header("Content-Type", _CTYPES.get(ext, "application/octet-stream"))
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_body(self):
        length = int(self.headers.get("Content-Length", 0))
        if not length:
            return {}
        raw = self.rfile.read(length)
        try:
            return json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return {}

    def _load_config(self):
        if os.path.isfile(self.config_path):
            return cfgmod.load_config(self.config_path)
        return cfgmod.default_config()

    def log_message(self, *a):  # silencia el log de acceso por defecto
        pass

    # -- GET ---------------------------------------------------------------
    def do_GET(self):
        parsed = urlparse(self.path)
        route = parsed.path
        qs = parse_qs(parsed.query)
        if route == "/" or route == "/index.html":
            return self._send_file(os.path.join(STATIC_DIR, "index.html"))
        if route.startswith("/static/"):
            name = os.path.basename(route[len("/static/"):])
            return self._send_file(os.path.join(STATIC_DIR, name))
        if route == "/api/catalog":
            return self._send_json({"catalog": cfgmod.catalog_public(),
                                    "modes": list(cfgmod.MODES),
                                    "actions": list(cfgmod.ACTIONS)})
        if route == "/api/config":
            cfg = self._load_config()
            return self._send_json({"config": cfg, "path": self.config_path,
                                    "exists": os.path.isfile(self.config_path),
                                    "problems": cfgmod.validate(cfg)})
        if route == "/api/doctor":
            return self._send_json(self._doctor())
        if route == "/api/log":
            return self._api_log(qs)
        self.send_error(404, "ruta desconocida")

    # -- POST --------------------------------------------------------------
    def do_POST(self):
        route = urlparse(self.path).path
        if route == "/api/config":
            return self._api_save_config()
        if route == "/api/protect":
            return self._api_protect()
        if route == "/api/genlib":
            return self._api_genlib()
        self.send_error(404, "ruta desconocida")

    # -- implementación de endpoints --------------------------------------
    def _doctor(self):
        return {
            "name": NAME, "version": __version__,
            "cc": toolchain.have("gcc") or toolchain.have("clang") or toolchain.have("cc"),
            "objcopy": toolchain.have("objcopy"),
            "strip": toolchain.have("strip"),
            "strace": toolchain.have("strace"),
            "arch_ok": toolchain.host_is_elf64_x86_64(),
        }

    def _api_save_config(self):
        body = self._read_body()
        cfg = body.get("config")
        if not isinstance(cfg, dict):
            return self._send_json({"ok": False, "error": "config inválida"}, 400)
        problems = cfgmod.validate(cfg)
        if problems and not body.get("force"):
            return self._send_json({"ok": False, "problems": problems}, 200)
        cfgmod.dump_config(cfg, self.config_path)
        return self._send_json({"ok": True, "path": self.config_path,
                                "problems": problems})

    def _api_protect(self):
        body = self._read_body()
        inp = body.get("input", "")
        out = body.get("output", "")
        if not inp or not os.path.isfile(inp):
            return self._send_json({"ok": False, "error": f"entrada no encontrada: {inp}"}, 200)
        if not out:
            out = inp + ".protected"
        from .. import pipeline
        cfg = self._load_config()
        log = BuildLogger(console=False, project=cfg.get("project", ""))
        try:
            info = pipeline.protect(inp, out, cfg, log)
            doc = log.finalize(extra_meta={"input": inp, "output": out})
            info.pop("key_hex", None)  # no exponer la clave por la API
            return self._send_json({"ok": doc["summary"]["ok"], "buildlog": doc,
                                    "info": info, "output": out})
        except Exception as exc:  # noqa: BLE001
            doc = log.finalize()
            return self._send_json({"ok": False, "error": str(exc),
                                    "buildlog": doc}, 200)

    def _api_genlib(self):
        body = self._read_body()
        out = os.path.abspath(body.get("output", "libdrmrt.a"))
        from ..layers import runtime_lib
        cfg = self._load_config()
        log = BuildLogger(console=False, project=cfg.get("project", ""))
        tmp = tempfile.mkdtemp(prefix="drmf_rt_")
        try:
            info = runtime_lib.genlib(cfg, out, tmp, log,
                                      out_include_dir=os.path.dirname(out) or ".")
            doc = log.finalize()
            return self._send_json({"ok": doc["summary"]["ok"], "buildlog": doc,
                                    "info": info, "output": out})
        except Exception as exc:  # noqa: BLE001
            doc = log.finalize()
            return self._send_json({"ok": False, "error": str(exc),
                                    "buildlog": doc}, 200)
        finally:
            import shutil
            shutil.rmtree(tmp, ignore_errors=True)

    def _api_log(self, qs):
        kind = (qs.get("kind") or ["build"])[0]
        path = (qs.get("path") or [""])[0]
        if not path:
            # por defecto, el log de build de la config
            path = self._load_config().get("log", {}).get("build", {}).get("path", "")
        if not path or not os.path.isfile(path):
            return self._send_json({"ok": False, "error": f"log no encontrado: {path}"}, 200)
        try:
            if kind == "runtime":
                events = []
                with open(path, "r", encoding="utf-8") as fh:
                    for line in fh:
                        line = line.strip()
                        if line:
                            try:
                                events.append(json.loads(line))
                            except ValueError:
                                pass
                return self._send_json({"ok": True, "kind": "runtime",
                                        "path": path, "events": events})
            with open(path, "r", encoding="utf-8") as fh:
                doc = json.load(fh)
            return self._send_json({"ok": True, "kind": "build", "path": path, "doc": doc})
        except (OSError, ValueError) as exc:
            return self._send_json({"ok": False, "error": str(exc)}, 200)


def serve(host="127.0.0.1", port=8777, config_path="drm.yaml",
          open_browser=True) -> int:
    Handler.config_path = os.path.abspath(config_path)
    httpd = ThreadingHTTPServer((host, port), Handler)
    url = f"http://{host}:{port}/"
    print(f"{NAME} panel en {url}")
    print(f"  config: {Handler.config_path}")
    print("  Ctrl-C para salir.")
    if open_browser:
        try:
            webbrowser.open(url)
        except Exception:  # noqa: BLE001
            pass
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nadiós.")
    finally:
        httpd.server_close()
    return 0
