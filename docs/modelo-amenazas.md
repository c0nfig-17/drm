# Modelo de amenazas (y qué NO hace DRM-Forge)

Un DRM que se vende como "inviolable" es humo. Esto es lo que DRM-Forge logra de
verdad, contra quién, y dónde están sus límites. Si vas a apostar tres años de
trabajo a esto, lee esta página entera.

## Principio

**El reversing nunca se vuelve imposible; se vuelve caro.** El objetivo
realista es subir el coste/tiempo/experiencia necesarios por encima de lo que el
atacante está dispuesto a invertir. Todo lo de aquí es *defensa en profundidad*:
varias capas baratas que, juntas, frenan al 95% y ralentizan al resto.

## Atacantes (de menor a mayor capacidad)

| Nivel | Perfil | Qué intenta | ¿Le frena DRM-Forge? |
|---|---|---|---|
| 0 | Curioso con `strings`/`objdump`/Ghidra sobre el fichero | leer secretos, símbolos, lógica estática | **Sí.** Payload cifrado: no hay símbolos, strings ni `.text` en reposo. |
| 1 | Analista dinámico con `gdb`/`strace`/`ltrace` | ver la ejecución, poner breakpoints | **En buena medida.** El loader no descifra bajo debugger; libdrmrt corta si se adjunta después. |
| 2 | Reverser con experiencia (IDA/Ghidra + dumping) | volcar el payload descifrado de memoria, hookear `execveat` | **Lo ralentiza, no lo impide.** Ver "Límites". |
| 3 | Equipo dedicado / unpacker automatizado | derrotar las capas sistemáticamente, recuperar la clave embebida | **Es cuestión de tiempo.** Aquí la defensa real es server-side. |

## Qué protege bien

- **Análisis estático del fichero.** El binario del cliente no revela strings,
  símbolos ni código en reposo. Un `strings`/Ghidra sobre el fichero no da nada
  útil del payload.
- **Primer intento de análisis dinámico.** `gdb ./app`, `strace ./app`,
  `ltrace ./app` hacen que el loader **se niegue a descifrar** (en enforce).
- **Parcheo del fichero.** La integridad del payload (SHA-256) detecta cualquier
  modificación del binario protegido en disco.
- **Manipulación en caliente** del código vigilado (`DRM_GUARD`): hooks inline o
  breakpoints software insertados tras el arranque los detecta la auto-integridad
  en RAM / el escaneo de `0xCC`.
- **Adjuntar un debugger a mitad de ejecución**: `tracerpid_poll` lo pilla en el
  siguiente tick.

## Límites (sé honesto con tu amigo)

1. **El payload se descifra en memoria.** Un reverser nivel 2 puede volcar el
   proceso (p.ej. desde `/proc/<pid>/mem`, el `memfd`, o un core dump) y
   recuperar el ELF original. Mitigación parcial: `tracerpid`/timing dificultan
   adjuntar herramientas, pero no lo impiden al 100%.
2. **La clave `embedded` es recuperable.** Está en el binario, aunque ofuscada.
   Quien entienda el loader la reconstruye. La estrategia `env` lo mejora (la
   clave no está en el fichero) a cambio de aprovisionarla en destino.
3. **Anti-debug evadible.** `LD_PRELOAD`-hooking de `ptrace`/`open`, breakpoints
   *hardware* (no 0xCC), renombrar el debugger, parchear `/proc`… todo existe.
   Cada control es una señal, no una muralla. Por eso se combinan.
4. **El loader es código y se puede estudiar.** Un atacante puede aislar el
   `execveat` y capturar el fd/mem que se le pasa. No hay ofuscación del propio
   loader más allá del strip (añadir ofuscación de flujo de control al loader
   sería una mejora futura).
5. **Nada de esto corre en terreno de confianza.** El binario está en la máquina
   del atacante; con tiempo suficiente, control total.

## Lo que DRM-Forge **no** es y no pretende ser

- No es antivirus-evasión ni oculta procesos/actividad: protege **tu propio**
  binario, no esconde comportamiento malicioso.
- No cifra datos del usuario ni gestiona licencias online (eso es complementario,
  y recomendado para lo crítico).
- No garantiza que el binario sea irreversible.

## Recomendación de diseño

Para lo verdaderamente valioso (el "algoritmo propietario" de tu amigo):

1. **Saca la joya del cliente.** Lo más sensible debería ejecutarse en servidor
   (API), no en el binario distribuido. Lo que no está en el binario no se
   reversea.
2. **Usa DRM-Forge para elevar el coste** del resto y para disuadir al 95%.
3. **Licencias online + telemetría** para detectar y revocar copias.
4. **Rota** claves/builds; no dependas de un secreto estático eterno.
5. **Empieza en `audit`**, mide falsos positivos, y endurece gradualmente.

DRM-Forge hace bien su parte (capas 0 y 1, y estorba a la 2). No le pidas que
sustituya a una arquitectura con lo crítico en servidor.

---

## Nota Windows (PE)

El backend Windows eleva el listón respecto a Linux en dos puntos del modelo:
la **capa 1** usa descifrado **autenticado (AEAD)** —un parcheo del payload se
detecta criptográficamente, no por heurística— y las técnicas anti-debug **no
se pueden enumerar** leyendo la IAT ni con `strings` (APIs resueltas por hash).
Aun así sigue siendo DRM *offline*: la clave es recuperable y el proceso puede
volcarse tras el descifrado (sobre todo en `run_mode: tempfile`). Sigue valiendo
la regla de oro: lo crítico, en servidor. Ver [windows.md](windows.md).
