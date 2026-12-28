# Validación en Windows real

El entorno donde se construye DRM-Forge (Linux) puede **cross-compilar e
inspeccionar** el PE protegido, pero **no ejecutarlo**. Esta carpeta es para que
tu compañero valide en una máquina Windows real que:

1. el binario protegido **hace lo mismo** que el original (no se rompe nada), y
2. el **anti-debug reacciona** ante un depurador.

## Preparación (en el equipo de build)

```bash
# protege el .exe en modo de pruebas (con log visible para diagnosticar)
python3 -m drmforge init --target windows -o drm.yaml --project MiApp
python3 -m drmforge protect -i MiApp.exe -o MiApp.protegido.exe -c drm.yaml
```

Para producción, pon `log.runtime.enabled: false` (modo silencioso) en `drm.yaml`
y vuelve a proteger: así el binario no filtra nada por `strings`.

### Atajo: validación estática en una orden (en tu propia máquina)

```bash
scripts/validar_exe.sh MiApp.exe
```

Empaqueta en silencioso, pasa `verify` (fugas + IAT) y demuestra que el payload
descifrado es **byte a byte idéntico** al original. Tu `.exe` no sale de tu
equipo. No ejecuta el PE (eso es el paso siguiente, en Windows).

## Validación funcional (en Windows)

Copia `MiApp.exe`, `MiApp.protegido.exe` y `validar.ps1` a la máquina Windows:

```powershell
powershell -ExecutionPolicy Bypass -File validar.ps1 .\MiApp.exe .\MiApp.protegido.exe
```

Debe dar `PASS` en código de salida y salida estándar. Si tu app recibe
argumentos, pásalos al final del comando.

## Validación anti-debug (manual, en Windows)

- **Depurador al arrancar**: abre el protegido con x64dbg / WinDbg / Visual
  Studio. En modo `enforce` debe negarse a ejecutar el payload.
- **Adjuntar en caliente**: si enlazaste `libdrmrt_win.a`, adjunta un depurador
  tras arrancar; el hilo de vigilancia debe reaccionar en pocos segundos.
- **Modo de ejecución**: con `windows.run_mode: tempfile` verás (Process Monitor)
  un `drmf_*.exe` temporal que se crea y se borra; con `memory` no hay fichero.
- **Fugas**: CFF Explorer / PE-bear no deben mostrar APIs anti-debug en la IAT.

## Si algo falla

Activa el log (`log.runtime.sink: stderr` o `file`) y protégelo de nuevo: cada
chequeo registra su veredicto. Empieza con todo en `audit` (solo registra, no
corta) para localizar qué control da falso positivo, y pásalo a `enforce` cuando
confirmes que no rompe tu caso. Cambia `run_mode` a `tempfile` si el modo
`memory` diera problemas con tu ejecutable concreto.
