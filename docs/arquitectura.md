# Arquitectura

DRM-Forge tiene un **orquestador en Python** (lo que corre en el CI) y unos
**componentes en C** que se compilan dentro del binario protegido o de la
librería de runtime. Todo se gobierna con un único `drm.yaml`.

```
            drm.yaml  ──►  config.py (catálogo = fuente única de verdad)
                               │
          ┌────────────────────┼─────────────────────────┐
          ▼                    ▼                          ▼
     pipeline.protect     genlib (runtime_lib)        panel (web)
          │                    │                          │
   ┌──────┴──────┐             │                   edita drm.yaml,
   ▼             ▼             ▼                   lanza builds,
 pack.py      strip.py   libdrmrt.a               ve logs
   │             │
   ▼             ▼
 loader +     strip de
 payload      símbolos
 cifrado
```

## El contenedor protegido (packer)

`drm protect` produce **un único ELF** = *loader* con el payload cifrado
empotrado. El payload (tu binario original) se embebe con `objcopy` como un
blob en una sección, **no** como un array C gigante (compila rápido y no deja
rastro textual).

Flujo del loader en ejecución (`drmforge/stub/loader.c`):

1. **Init de logging** (según config; en producción, silencioso).
2. **Chequeos anti-debug** de la tabla generada `DRMF_STUB_CONTROLS[]`.
   Cada uno registra su veredicto.
3. **Política**: en `audit` solo logea; en `enforce`, según la reacción:
   - `refuse`/`exit` → **termina sin descifrar** (el payload nunca aparece).
   - `delayed` → continúa, pero deja una marca (`DRMF_TRIP`) para que
     `libdrmrt` degrade más tarde.
4. **Integridad del payload cifrado** (SHA-256) → detecta parcheo en disco.
5. **Descifrado** ChaCha20 en memoria + verificación de magic ELF.
6. **`memfd_create` + `execveat(AT_EMPTY_PATH)`** → ejecuta el payload desde
   un descriptor de memoria, pasando `argv`/`environ` originales. El proceso
   se reemplaza; el comportamiento es idéntico al original.

### ¿Por qué `memfd` + `execveat`?

Permite ejecutar un ELF completo sin escribirlo a disco en claro. El binario
original mantiene su *loader* dinámico, su enlazado y su comportamiento intactos
— por eso el rendimiento y la funcionalidad no se ven afectados (el único coste
es descifrar una vez al arrancar).

## La librería de runtime (`libdrmrt`)

`drm genlib` genera `drmrt_gen.h` desde tu `drm.yaml` y compila
`runtime/src/drmrt.c` + los módulos compartidos en un `libdrmrt.a` con la
configuración embebida. Un `__attribute__((constructor))` arranca un hilo que,
cada `tick`, ejecuta los módulos de runtime activos.

- **Región vigilada**: las funciones marcadas con `DRM_GUARD` (y algunas de la
  propia librería) van a la sección `drmf_text`. La auto-integridad y el escaneo
  de breakpoints operan sobre `[__start_drmf_text, __stop_drmf_text)`.
- **Línea base**: se toma al arrancar (se asume limpio). Por tanto se detecta
  manipulación **posterior** al arranque; el parcheo *previo* del fichero lo
  cubre la integridad del payload del packer.

> ⚠️ **Enlazado**: al ser un `.a`, el enlazador descarta los objetos no
> referenciados — incluido el constructor. Usa `-Wl,--whole-archive` **o** llama
> a `drm_rt_init()` al inicio de `main()`. Si no, la protección desaparece en
> silencio (el toolkit avisa de esto).

## Criptografía

ChaCha20 (RFC 8439) implementado en Python (`crypto.py`) y en C
(`stub/chacha20.c`), **idénticos bit a bit** (verificado por test de interop en
cada `make test`). Clave de 256 bits, nonce de 96 bits, contador por bloque.

Estrategias de clave:

- **`embedded`** (por defecto): la clave va en el binario, ofuscada
  (XOR con máscara). Recuperable por un atacante con esfuerzo; sirve para que el
  payload no sea legible *en reposo*.
- **`env`**: la clave **no** se embebe; se aporta por variable de entorno en el
  equipo destino. Más fuerte (el binario por sí solo no descifra), a cambio de
  tener que aprovisionar la clave.

## Logging

- **Build** (`logging_util.py`): un JSON `{meta, events[], summary}`. Cada capa
  emite `{seq, ts, layer, action, status, detail, duration_ms}`.
- **Runtime** (`stub/drmf_log.c`): **JSONL**, una línea por evento, con el mismo
  vocabulario (`clean`/`detected`/`error`). Sinks: `stderr`, `file`, `none`.
- En modo silencioso (`none`) se define `DRMF_SILENT`: los literales de log y el
  nombre del proyecto **no** quedan en el binario (combinado con
  `--gc-sections`, el código de logging se elimina).

## Portabilidad a otros SO

Lo específico de Linux/ELF: el loader (`memfd`/`execveat`), la lectura de
`/proc`, el empotrado con `objcopy` y las secciones ELF. Para Windows (PE) se
añadiría un backend de loader (p.ej. carga manual en memoria + `NtQueryInformationProcess`/
`IsDebuggerPresent`/`CheckRemoteDebuggerPresent` para los anti-debug). El
catálogo, la config, el panel, el logging, la cripto y la estructura del
pipeline se reutilizan tal cual.
