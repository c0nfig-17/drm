# DRM-Forge

**Toolkit de protección (hardening / anti-tamper) para binarios C compilados.**
Pensado para enchufarse en un CI/CD: toma el binario **ya compilado**, le aplica
un *pipeline* de capas de protección configurables (cifrado + loader anti-debug,
ofuscación estática, integridad, protección continua en proceso) y produce un
binario protegido **equivalente en funcionalidad**.

> ⚠️ **Alcance actual:** implementación de referencia para **Linux ELF x86-64**.
> La arquitectura (config, panel, logging, pipeline, cripto, conceptos
> anti-debug) es portable; el *loader* y los detalles ELF son específicos de SO.
> Para Windows (PE) habría que añadir un backend de *loader* (el ~80% se
> reaprovecha). Ver [docs/arquitectura.md](docs/arquitectura.md).

> 🔐 **Honestidad primero:** esto **eleva el coste** del reversing, no lo hace
> imposible. Un atacante decidido puede volcar desde memoria o *hookear*
> `execveat`; la clave embebida es, por definición, recuperable en un DRM
> offline. Para lo verdaderamente crítico, combínalo con lógica en servidor y
> licencias online. Ver [docs/modelo-amenazas.md](docs/modelo-amenazas.md).

---

## Las dos piezas

1. **`drm pack` — packer post-build (no necesita el código fuente).**
   Cifra el binario con ChaCha20 y lo envuelve en un *loader* que, **antes de
   descifrar**, ejecuta chequeos anti-debug. Si hay un depurador, el payload
   **nunca se descifra**. El binario original se ejecuta desde memoria
   (`memfd_create` + `execveat`), **sin tocar disco en claro**. Resultado: sin
   símbolos, sin *strings*, sin `.text` legible en reposo; y el análisis
   dinámico inicial tropieza con el anti-debug.

2. **`libdrmrt` — protección continua en proceso (link-time, opcional).**
   Una librería estática que el desarrollador enlaza en su app. Un hilo vigila
   **durante toda la ejecución**: `TracerPid`, auto-integridad de código en RAM
   y breakpoints software. Defensa en profundidad para lo que ocurre *después*
   de arrancar.

Ambas se gobiernan con **un solo `drm.yaml`**, comparten **el mismo formato de
log** y respetan el modo **`audit` vs `enforce`**.

## Requisitos

- Linux x86-64, `gcc` o `clang`, `binutils` (`objcopy`, `strip`, `ar`).
- Python 3.9+ con `PyYAML`.
- (Opcional) `strace` para las pruebas de bloqueo.

Comprueba tu entorno:

```bash
./drm doctor
```

## Quickstart

```bash
# 1. Genera la configuración
./drm init --project mi-agente -o drm.yaml

# 2. (Opcional) elige controles visualmente
./drm panel -c drm.yaml          # abre http://127.0.0.1:8777

# 3. Protege tu binario ya compilado
./drm protect -c drm.yaml -i ./mi-agente -o ./mi-agente.protected

# 4. (Opcional) protección continua: genera y enlaza libdrmrt
./drm genlib -c drm.yaml -o libdrmrt.a --include-dir .
gcc miapp.c -I. -Wl,--whole-archive -L. -ldrmrt -Wl,--no-whole-archive -lpthread -o miapp
```

Ver todo junto:

```bash
./examples/demo.sh
```

## Modo auditoría: valida antes de hacer cumplir

El mayor riesgo de un DRM es **romper la funcionalidad del cliente**. Por eso
cada control tiene dos modos:

- **`audit`** — solo **registra en el log** lo que *saltaría*; no interfiere.
- **`enforce`** — actúa según su reacción (`refuse` / `exit` / `delayed`).

Flujo recomendado: despliega en **audit** con logging a fichero, revisa en
staging que no haya falsos positivos (p.ej. un APM que usa `LD_PRELOAD`), y pasa
a **enforce** solo los controles limpios.

```bash
# en staging, con logs:
./drm protect -c drm-audit.yaml -i app -o app.audit
./app.audit            # corre normal; el log dice qué habría saltado
```

> Sin logs no hay forma de entender qué se rompió. El toolkit logea **tanto el
> build** (`build.drmlog.json`) **como el runtime** (JSONL), y el panel los pinta.

## Integración en CI/CD

```yaml
# ejemplo (pseudo-pipeline)
build:
  script:
    - make                                  # compila tu binario -> ./miagente
    - ./drm protect -c drm.yaml -i ./miagente -o ./miagente.protected \
        --build-log artifacts/drm-build.json
  artifacts:
    paths: [ ./miagente.protected, artifacts/drm-build.json ]
```

El `--build-log` deja un JSON con **qué capa se aplicó, cuál se omitió y cuál
falló**, para diagnosticar el pipeline sin adivinar.

## Controles disponibles

| id | componente | qué hace | riesgo |
|---|---|---|---|
| `packer.anti_debug.ptrace_self` | loader | `PTRACE_TRACEME` vía hijo | bajo |
| `packer.anti_debug.tracerpid` | loader | `TracerPid` de `/proc/self/status` | bajo |
| `packer.anti_debug.timing_rdtsc` | loader | detecta single-step por tiempo | medio |
| `packer.anti_debug.parent_check` | loader | proceso padre = gdb/strace/… | medio |
| `packer.anti_debug.env_ldpreload` | loader | `LD_PRELOAD` / `LD_AUDIT` | medio |
| `packer.integrity_payload` | loader | hash del payload cifrado (anti-parcheo) | bajo |
| `post.strip` | build | quita símbolos/notas/comentarios | bajo |
| `runtime.tracerpid_poll` | libdrmrt | vigila debugger en continuo | medio |
| `runtime.self_integrity` | libdrmrt | hash de `.text` vigilado en RAM | alto |
| `runtime.breakpoint_scan` | libdrmrt | busca `0xCC` nuevos | medio |

Detalle completo en [docs/controles.md](docs/controles.md). Lista en vivo:
`./drm catalog -v`.

## CLI

```
drm doctor                     comprueba la toolchain
drm init [-o drm.yaml]         genera config por defecto
drm catalog [-v]               lista los controles
drm protect -i IN -o OUT [-c]  aplica el pipeline al binario
drm genlib [-o libdrmrt.a]     genera la librería de runtime
drm verify -i OUT [--run]      inspecciona un protegido (fugas, ejecución)
drm panel [-c drm.yaml]        panel web local
```

## Estructura del repo

```
drm/
├── drm                      wrapper de la CLI (python3 -m drmforge)
├── drmforge/                orquestador en Python
│   ├── cli.py  config.py  pipeline.py  crypto.py  logging_util.py  toolchain.py
│   ├── layers/              pack.py  strip.py  runtime_lib.py
│   ├── stub/                loader.c y módulos C (anti-debug, cripto, sha256, log)
│   └── panel/               servidor + UI web
├── runtime/                 libdrmrt (protección continua)
│   ├── include/drmrt.h  src/drmrt.c  Makefile
├── examples/                hello.c + demo.sh
├── tests/                   run_tests.py (integración)
└── docs/                    arquitectura, modelo de amenazas, controles
```

## Desarrollo

```bash
make test        # batería de integración (compila, empaqueta, ejecuta, verifica)
make demo        # demo end-to-end
make lib         # build directo de libdrmrt (config por defecto)
make clean
```

## Licencia

Uso interno / a definir por el propietario del proyecto.
