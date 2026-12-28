<#
  Validación estática local del empaquetado Windows sobre UN .exe/.bin.
  El binario NUNCA sale de tu equipo. Wrapper de scripts/validar_exe.py.

  Uso (PowerShell, desde la carpeta del proyecto):
      .\scripts\validar_exe.ps1 C:\ruta\MiAgente.exe [directorio_salida]
#>
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$py = Get-Command python -ErrorAction SilentlyContinue
if (-not $py) { $py = Get-Command py -ErrorAction SilentlyContinue }
if (-not $py) { Write-Error "No encuentro Python. Instálalo desde python.org y marca 'Add to PATH'."; exit 2 }
& $py.Source (Join-Path $root "scripts\validar_exe.py") @args
exit $LASTEXITCODE
