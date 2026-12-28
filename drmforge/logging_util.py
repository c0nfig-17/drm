"""Logging estructurado de build para DRM-Forge.

Dos objetivos del usuario:
  1. "o generas logs o no hay manera de entender qué se ha roto" -> cada capa
     emite un registro con qué hizo, si fue ok/omitida/fallo, y cuánto tardó.
  2. El panel debe poder leer y pintar estos logs -> formato JSON estable.

El log de build se escribe como un único objeto JSON:
  {
    "schema": 1,
    "meta": {...},
    "events": [ {ts, seq, layer, action, status, detail, extra...}, ... ],
    "summary": {...}
  }
El log de runtime (lo escribe el stub/libdrmrt en C) usa el MISMO vocabulario
de `status`/`verdict` para que el panel los trate igual.
"""
from __future__ import annotations

import contextlib
import json
import sys
import time
from dataclasses import dataclass, field, asdict
from typing import Any

from .version import LOG_SCHEMA

# Vocabulario de estado compartido con el runtime en C.
STATUS_OK = "ok"            # la capa se aplicó correctamente
STATUS_SKIPPED = "skipped"  # desactivada por config o no aplicable
STATUS_WARN = "warn"        # se aplicó pero con avisos
STATUS_FAILED = "failed"    # la capa falló de forma controlada
STATUS_ERROR = "error"      # excepción inesperada
STATUS_INFO = "info"        # informativo

_COLORS = {
    STATUS_OK: "\033[32m",
    STATUS_SKIPPED: "\033[90m",
    STATUS_WARN: "\033[33m",
    STATUS_FAILED: "\033[31m",
    STATUS_ERROR: "\033[41;97m",
    STATUS_INFO: "\033[36m",
}
_RESET = "\033[0m"
_BOLD = "\033[1m"


@dataclass
class Event:
    seq: int
    ts: float
    layer: str
    action: str
    status: str
    detail: str = ""
    duration_ms: float | None = None
    extra: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        extra = d.pop("extra")
        d.update(extra)
        if d["duration_ms"] is None:
            d.pop("duration_ms")
        return d


class BuildLogger:
    def __init__(self, path: str | None = None, console: bool = True,
                 project: str = "", color: bool | None = None):
        self.path = path
        self.console = console
        self.project = project
        self.events: list[Event] = []
        self._seq = 0
        self._t0 = time.time()
        if color is None:
            color = sys.stderr.isatty()
        self.color = color

    # -- emisión de eventos -------------------------------------------------
    def event(self, layer: str, action: str, status: str, detail: str = "",
              duration_ms: float | None = None, **extra: Any) -> Event:
        self._seq += 1
        ev = Event(seq=self._seq, ts=time.time(), layer=layer, action=action,
                   status=status, detail=detail, duration_ms=duration_ms,
                   extra=extra)
        self.events.append(ev)
        if self.console:
            self._print(ev)
        return ev

    def info(self, layer: str, detail: str, **extra: Any) -> Event:
        return self.event(layer, "info", STATUS_INFO, detail, **extra)

    def _print(self, ev: Event) -> None:
        tag = ev.status.upper()
        dur = f" ({ev.duration_ms:.0f}ms)" if ev.duration_ms is not None else ""
        line = f"  [{tag:^7}] {ev.layer}: {ev.action}"
        if ev.detail:
            line += f" — {ev.detail}"
        line += dur
        if self.color:
            c = _COLORS.get(ev.status, "")
            line = f"  {c}[{tag:^7}]{_RESET} {_BOLD}{ev.layer}{_RESET}: {ev.action}"
            if ev.detail:
                line += f" — {ev.detail}"
            line += f"\033[90m{dur}{_RESET}" if dur else ""
        print(line, file=sys.stderr)

    # -- cronometraje de una capa ------------------------------------------
    @contextlib.contextmanager
    def stage(self, layer: str, action: str = "aplicar"):
        """Context manager que cronometra una capa y captura excepciones.

        Uso:
            with log.stage("strip") as st:
                ...
                st.ok("quitados 3 secciones")   # o st.skip(...), st.warn(...)
        Si el bloque lanza, se registra como ERROR y se re-lanza.
        """
        handle = _StageHandle(self, layer, action)
        t0 = time.time()
        try:
            yield handle
        except Exception as exc:  # noqa: BLE001 — queremos registrar cualquier fallo
            dur = (time.time() - t0) * 1000
            if not handle._emitted:
                self.event(layer, action, STATUS_ERROR, f"excepción: {exc}",
                           duration_ms=dur)
            raise
        else:
            if not handle._emitted:
                dur = (time.time() - t0) * 1000
                self.event(layer, action, STATUS_OK, duration_ms=dur)

    # -- resumen y persistencia --------------------------------------------
    def summarize(self) -> dict[str, Any]:
        applied = [e.layer for e in self.events if e.status == STATUS_OK]
        failed = [e.layer for e in self.events if e.status in (STATUS_FAILED, STATUS_ERROR)]
        skipped = [e.layer for e in self.events if e.status == STATUS_SKIPPED]
        warned = [e.layer for e in self.events if e.status == STATUS_WARN]
        return {
            "total_eventos": len(self.events),
            "aplicadas": applied,
            "fallidas": failed,
            "omitidas": skipped,
            "con_avisos": warned,
            "ok": len(failed) == 0,
            "duracion_total_ms": (time.time() - self._t0) * 1000,
        }

    def finalize(self, extra_meta: dict[str, Any] | None = None) -> dict[str, Any]:
        summary = self.summarize()
        doc = {
            "schema": LOG_SCHEMA,
            "kind": "build",
            "meta": {
                "project": self.project,
                "started_at": self._t0,
                "finished_at": time.time(),
                **(extra_meta or {}),
            },
            "events": [e.to_dict() for e in self.events],
            "summary": summary,
        }
        if self.path:
            with open(self.path, "w", encoding="utf-8") as fh:
                json.dump(doc, fh, indent=2, ensure_ascii=False)
        if self.console:
            self._print_summary(summary)
        return doc

    def _print_summary(self, s: dict[str, Any]) -> None:
        ok = s["ok"]
        head = "RESULTADO: OK" if ok else "RESULTADO: CON FALLOS"
        if self.color:
            c = _COLORS[STATUS_OK] if ok else _COLORS[STATUS_FAILED]
            head = f"{c}{_BOLD}{head}{_RESET}"
        print(f"\n{head}  "
              f"(aplicadas={len(s['aplicadas'])}, "
              f"omitidas={len(s['omitidas'])}, "
              f"fallidas={len(s['fallidas'])}, "
              f"{s['duracion_total_ms']:.0f}ms)", file=sys.stderr)
        if s["fallidas"]:
            print(f"  capas con problemas: {', '.join(s['fallidas'])}", file=sys.stderr)


class _StageHandle:
    def __init__(self, logger: BuildLogger, layer: str, action: str):
        self._logger = logger
        self._layer = layer
        self._action = action
        self._emitted = False
        self._t0 = time.time()

    def _emit(self, status: str, detail: str = "", **extra: Any) -> Event:
        self._emitted = True
        dur = (time.time() - self._t0) * 1000
        return self._logger.event(self._layer, self._action, status, detail,
                                   duration_ms=dur, **extra)

    def ok(self, detail: str = "", **extra: Any) -> Event:
        return self._emit(STATUS_OK, detail, **extra)

    def skip(self, detail: str = "", **extra: Any) -> Event:
        return self._emit(STATUS_SKIPPED, detail, **extra)

    def warn(self, detail: str = "", **extra: Any) -> Event:
        return self._emit(STATUS_WARN, detail, **extra)

    def fail(self, detail: str = "", **extra: Any) -> Event:
        return self._emit(STATUS_FAILED, detail, **extra)
