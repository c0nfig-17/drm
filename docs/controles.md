# Referencia de controles

Cada control se configura en la sección `controls` del `drm.yaml`:

```yaml
controls:
  packer.anti_debug.tracerpid: { enabled: true, mode: enforce, action: refuse }
```

- **`enabled`**: on/off.
- **`mode`**: `audit` (solo logea) | `enforce` (actúa).
- **`action`** (si aplica): reacción en enforce.
- parámetros extra según el control (p.ej. `interval_ms`).

**Reacciones:**
- `refuse` — (solo loader) no descifra; sale con el código señuelo. El payload no aparece.
- `exit` — termina de inmediato.
- `delayed` — sigue, pero degrada/sale tras un retardo pseudo-aleatorio (desacopla causa y efecto, encarece el diagnóstico al atacante). En el loader, deja la marca `DRMF_TRIP` para que `libdrmrt` actúe después.

Lista en vivo con descripciones: `./drm catalog -v`.

---

## Anti-debug del loader (pre-descifrado)

Se ejecutan **antes** de descifrar el payload. En `enforce`+`refuse`/`exit`, una
detección impide que el payload llegue a existir en memoria.

### `packer.anti_debug.ptrace_self` · riesgo bajo
`PTRACE_TRACEME` ejecutado en un **proceso hijo** (no en el que hará `execve`,
para no colgarlo). Si ya hay un tracer en el árbol, falla → detección. Fiable y
barato. Falso positivo solo si algo traza legítimamente el árbol (raro en prod).

### `packer.anti_debug.tracerpid` · riesgo bajo
Lee `TracerPid` de `/proc/self/status`. `!= 0` ⇒ debugger adjunto. Es el caballo
de batalla: fiable, sin efectos colaterales, detecta `gdb`/`strace` directos.
Evadible solo parcheando `/proc` o hookeando `open`/`read`.

### `packer.anti_debug.timing_rdtsc` · riesgo medio · (por defecto: off, audit)
Mide ciclos con `RDTSC` (mínimo de varias muestras). El single-stepping dispara
el umbral. **Ruidoso**: VMs/carga alta pueden dar falsos positivos. Úsalo en
`audit` primero. No detecta un debugger meramente adjunto sin single-step.

### `packer.anti_debug.parent_check` · riesgo medio · (por defecto: audit)
Lee `/proc/<ppid>/comm` y busca nombres de herramientas (`gdb`, `lldb`,
`strace`, `ltrace`, `radare2`, `valgrind`, `ida`, `x64dbg`…). Heurístico y
evadible (renombrar el binario). Señal complementaria.

### `packer.anti_debug.env_ldpreload` · riesgo medio
Detecta `LD_PRELOAD` / `LD_AUDIT` en el entorno (inyección de librerías para
hookear). **Cuidado**: sanitizers, jemalloc y algunos APM usan `LD_PRELOAD`
legítimamente → valida en `audit` antes de `enforce`.

---

## Integridad del loader

### `packer.integrity_payload` · riesgo bajo
El loader verifica el SHA-256 del **payload cifrado** antes de descifrar.
Detecta parcheo del binario protegido en disco. Coste ínfimo; déjalo activo.

---

## Ofuscación estática (build)

### `post.strip` · riesgo bajo
Elimina del binario final (el loader) símbolos, info de debug, `.comment`,
`.note.*`. El payload ya va cifrado; esto limpia el envoltorio. Sin impacto en
ejecución. Parámetro `strip_section_headers` (agresivo) está reservado (no
implementado; eliminar la tabla de secciones de ELF es frágil).

---

## Runtime continuo (`libdrmrt`, link-time)

Requieren enlazar la librería. Vigilan **durante** la ejecución. Reacciones:
`exit` | `delayed` (no `refuse`, que solo tiene sentido pre-descifrado).

### `runtime.tracerpid_poll` · riesgo medio
Un hilo revisa `TracerPid` cada `interval_ms` (por defecto 1500). Detecta
debuggers adjuntados **después** del arranque. Parámetro: `interval_ms`.

### `runtime.self_integrity` · riesgo alto
Hashea la región vigilada (`drmf_text`: funciones `DRM_GUARD`) en RAM y la
compara con la línea base tomada al arrancar. Detecta hooks inline / parcheo en
caliente. **Delicado**: incompatible con código auto-modificante y puede chocar
con instrumentación. Valídalo a fondo en `audit`.

### `runtime.breakpoint_scan` · riesgo medio · (por defecto: audit)
Cuenta bytes `0xCC` (INT3) en la región vigilada frente a la línea base. Un
aumento ⇒ breakpoints software nuevos. Evadible con breakpoints *hardware*.

---

## Cómo marcar código para la región vigilada

`self_integrity` y `breakpoint_scan` cubren la sección `drmf_text`. Marca tus
funciones sensibles para incluirlas:

```c
#include "drmrt.h"
int DRM_GUARD validar_licencia(const char *k) { /* ... */ }
```

Cuanto más de tu lógica crítica pongas en `drmf_text`, más cubre la
auto-integridad (a cambio de más coste por tick al hashear una región mayor).

---

## Controles Windows (PE)

El backend Windows tiene su propio juego de controles (prefijo `win.`), que
`drm catalog --target windows` lista. Resumen y detalle de arquitectura en
[windows.md](windows.md): suite anti-debug específica de Windows (PEB,
NtQueryInformationProcess, DR, etc.), descifrado **AEAD**, resolución de **APIs
por hash** (sin IAT), y la librería de runtime `libdrmrt_win.a`. Comparten el
mismo `drm.yaml`, modos `audit`/`enforce` y acciones `refuse`/`exit`/`delayed`.
