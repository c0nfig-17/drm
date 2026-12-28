# Backend Windows (PE)

Protege ejecutables Windows (`.exe`, y `.bin` que sea PE) para **x86-64**.
Cross-compila con **mingw-w64**; comparte config, panel, logging, modos
`audit`/`enforce` y vocabulario con el backend Linux, y añade endurecimiento
pensado para **elevar el coste** del reversing.

> **No incluye** (decisión de alcance acordada): nada anti-VM / anti-sandbox,
> ni inyección en otros procesos, ni *process hollowing*, ni evasión de EDR
> (syscalls directas, etc.), ni componentes de kernel. Solo auto-protección del
> binario propio, bajo autorización.

## Uso NATIVO en Windows (CMD / PowerShell, sin WSL)

La herramienta corre en Windows directamente. Autodetecta el `gcc`/`objcopy`/`ar`
del mingw-w64 que tengas en el `PATH` (no necesita el prefijo `x86_64-w64-mingw32-`).

**Requisitos (una vez):**

1. **Python 3** desde [python.org](https://www.python.org/downloads/) — en el
   instalador marca **“Add python.exe to PATH”**. Luego:
   ```
   pip install pyyaml
   ```
2. **Un mingw-w64 nativo** (GCC para Windows), portable y sin instalador:
   - [WinLibs](https://winlibs.com/) (UCRT) — descomprime y añade su `bin\` al `PATH`, o
   - [w64devkit](https://github.com/skeeto/w64devkit/releases) — un único `.zip`.

   Comprueba en una consola nueva:
   ```
   gcc --version
   ```

**Lanzar (desde la carpeta del proyecto, la que contiene `drmforge\`):**

En **CMD**:
```
drm doctor
```

En **PowerShell** (o si prefieres ser explícito):
```
python -m drmforge doctor
```

`drm doctor` debe terminar en **“estado Windows: listo”**.

**Proteger el `.exe`:**

```
drm init --target windows -o drm.yaml --project MiAgente
```

```
drm protect -i MiAgente.exe -o MiAgente.protegido.exe -c drm.yaml
```

**Validación estática en una orden** (empaqueta + `verify` + prueba byte-a-byte;
el binario no sale de tu equipo):

PowerShell:
```
.\scripts\validar_exe.ps1 MiAgente.exe
```

CMD:
```
python scripts\validar_exe.py MiAgente.exe
```

En Windows nativo **sí puedes ejecutar** el binario protegido para la prueba
funcional/anti-debug; en `tempfile` el payload descifrado es un fichero temporal
transitorio, en `memory` no toca disco.

## Qué aporta frente al backend Linux

| Técnica | Detalle |
|---|---|
| **AEAD autenticado** | El payload se cifra con **ChaCha20-Poly1305 (RFC 8439)**. El loader verifica el tag **antes** de ejecutar: una clave errónea o un solo bit manipulado abortan sin ejecutar nada. Sustituye al SHA-256 no autenticado. |
| **APIs por hash (sin IAT)** | El loader resuelve `ntdll`/`kernel32` recorriendo el **PEB** y la tabla de *exports* por hash **ror13**. En la IAT del binario protegido **no** aparecen `NtQueryInformationProcess`, `IsDebuggerPresent`, etc.; tampoco como *strings*. |
| **Literales ofuscados** | Cadenas sensibles (p.ej. el patrón de instrumentación) van XOR-ofuscadas y se descifran en pila. |
| **Suite anti-debug Windows** | Ver tabla abajo. |
| **Modo silencioso real** | Sin logging de runtime, el binario no contiene nombres de controles ni del proyecto (`strings` limpio). |

## Controles anti-debug (loader, antes de descifrar)

`IsDebuggerPresent`, lectura directa de **PEB.BeingDebugged** (gs:[0x60], sin
API), **NtGlobalFlag**, **CheckRemoteDebuggerPresent**, y
**NtQueryInformationProcess** con `ProcessDebugPort` / `ProcessDebugFlags` /
`ProcessDebugObjectHandle`, **breakpoints hardware** (registros DR vía
`NtGetContextThread`), **timing RDTSC**, y **escaneo de DLLs de instrumentación**
inyectadas (tipo Frida; patrón ofuscado, detección por subcadena para tolerar
nombres versionados). Cada uno se activa/desactiva y tiene modo
(`audit`/`enforce`) y acción (`refuse`/`exit`/`delayed`) en el `drm.yaml`.

`drm catalog --target windows` los lista todos.

## Ejecución del payload: dos modos

`windows.run_mode` en el `drm.yaml`:

- **`tempfile`** (por defecto, el más fiable): escribe el payload descifrado a un
  fichero temporal, lo lanza con `CreateProcess`, espera y lo borra. El texto en
  claro es **transitorio** y se elimina al terminar. Máxima compatibilidad
  (lo ejecuta el cargador real de Windows).
- **`memory`**: mapea el PE manualmente en el propio proceso (secciones,
  relocalizaciones, imports, callbacks TLS, protecciones) y salta a su
  *entrypoint*. **Sin tocar disco.** Más fuerte, pero ejecutar un `.exe` dentro
  del propio proceso tiene casos límite (CRT/TLS/SEH) que dependen del binario.
- **`memory_then_tempfile`**: intenta `memory`; si **el montaje** falla, cae a
  `tempfile` (no cae tras entrar al payload).

**Recomendación:** empieza con `tempfile` (seguro), y si quieres el “sin disco”,
valida `memory` con *tu* ejecutable en Windows real antes de adoptarlo.

## Protección continua (link-time): `libdrmrt_win.a`

Equivalente Windows de `libdrmrt`. Se enlaza en el binario del compañero
(requiere su fuente) y arranca un hilo que revisa anti-debug **después** del
arranque, con *watchdog* que detecta que lo maten/suspendan. Genérala con
`drm genlib-win`. En este modo *lean*, un control de runtime en `audit` no se
compila (aún sin logging de runtime en Windows); usa `enforce`.

## `.bin` que no es un PE: `protect-data`

Si el `.bin` es en realidad un PE, el packer lo detecta por **cabecera** (no por
extensión) y lo empaqueta como auto-ejecutable. Si es un **blob de datos crudo**,
no se “ejecuta” (eso sería un *runner* de shellcode): se protege como dato con
`drm protect-data`, que produce un contenedor `.drmc` cifrado (AEAD) y las
fuentes C de una API `drmf_reveal()` para revelarlo en memoria. La clave la
gestiona la infraestructura del compañero (no va en el contenedor).

## Qué está validado, y dónde

**Automático en Linux** (`python3 tests/run_tests_win.py`), porque es lógica
portable o inspección estática:

- AEAD contra el **vector oficial del RFC 8439** + interop C↔Python + rechazo de
  manipulación.
- Hash ror13 **idéntico** C↔Python (el packer precalcula lo que el loader resuelve).
- *Parsing* PE del loader (tabla de *exports* por hash, *imports*, *relocs*)
  contrastado con `objdump` sobre PEs reales.
- El PE protegido es válido y **no filtra** nombres de técnicas ni proyecto ni
  payload (`strings`), y su **IAT no contiene APIs anti-debug**.
- `protect-data`: *unwrap* en C **byte-idéntico** al original; clave errónea
  rechazada.
- `libdrmrt_win.a` compila y enlaza en un consumidor sin exponer APIs anti-debug.

**Requiere Windows real** (no ejecutable aquí): el comportamiento anti-debug en
vivo (las APIs de depuración, los registros DR), el mapeo en memoria y el
arranque del payload. Harness y guía en [`tests/windows/`](../tests/windows/).

## Límites (honestidad)

Sigue siendo DRM *offline*: la clave va embebida (ofuscada con máscara), luego es
recuperable; un atacante con Windows puede volcar el proceso tras el descifrado
(sobre todo en `tempfile`). Esto **encarece** el análisis, no lo impide. Para lo
crítico, combínalo con lógica en servidor / licencias online.
