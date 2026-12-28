# Validación en Windows real del binario protegido por DRM-Forge.
# Uso:  powershell -ExecutionPolicy Bypass -File validar.ps1 .\original.exe .\protegido.exe [args...]
#
# Comprueba que el binario PROTEGIDO se comporta como el ORIGINAL (mismo código
# de salida y misma salida estándar) en ejecución normal. NO prueba el anti-debug
# (eso es manual, abajo). Pensado para la máquina del compañero; aquí (Linux) no
# se puede ejecutar un PE.
param(
    [Parameter(Mandatory=$true)][string]$Original,
    [Parameter(Mandatory=$true)][string]$Protegido,
    [Parameter(ValueFromRemainingArguments=$true)][string[]]$Args
)

function Run($exe, $args) {
    $out = & $exe @args 2>&1 | Out-String
    return @{ code = $LASTEXITCODE; out = $out }
}

Write-Host "== Ejecución normal: original vs protegido ==" -ForegroundColor Cyan
$o = Run $Original $Args
$p = Run $Protegido $Args

Write-Host ("original  : exit={0}" -f $o.code)
Write-Host ("protegido : exit={0}" -f $p.code)

$okCode = ($o.code -eq $p.code)
$okOut  = ($o.out.Trim() -eq $p.out.Trim())

if ($okCode) { Write-Host "[PASS] mismo codigo de salida" -ForegroundColor Green }
else { Write-Host "[FAIL] codigos de salida distintos" -ForegroundColor Red }

if ($okOut) { Write-Host "[PASS] misma salida estandar" -ForegroundColor Green }
else {
    Write-Host "[WARN] la salida difiere (revisa si el programa imprime rutas/tiempos variables)" -ForegroundColor Yellow
    Write-Host "----- original -----"; Write-Host $o.out
    Write-Host "----- protegido -----"; Write-Host $p.out
}

Write-Host ""
Write-Host "== Pruebas manuales de anti-debug (hazlas a mano) ==" -ForegroundColor Cyan
Write-Host @"
  1) Lanza el protegido bajo un depurador (x64dbg, WinDbg o Visual Studio).
     En modo enforce debe NEGARSE a ejecutar el payload (salir, p.ej. exit=1).
  2) Adjunta un depurador DESPUES de arrancar: si enlazaste libdrmrt_win,
     el hilo de vigilancia debe reaccionar (salir) en pocos segundos.
  3) Con Process Monitor puedes ver, en modo 'tempfile', un fichero temporal
     drmf_*.exe que se crea y se borra; en modo 'memory' no habra fichero.
  4) 'strings' / un visor de PE (CFF Explorer, PE-bear) NO debe mostrar
     nombres de APIs anti-debug ni la IAT con NtQueryInformationProcess, etc.
Si en modo enforce el programa NO arranca ni siquiera sin depurador, prueba a
poner controles en 'audit' uno a uno (o cambia windows.run_mode a 'tempfile')
y revisa el log para ver cual es el problema.
"@
if ($okCode -and $okOut) { exit 0 } else { exit 1 }
