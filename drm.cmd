@echo off
rem Lanzador nativo de DRM-Forge para Windows (CMD / PowerShell).
rem Uso:  drm doctor   |   drm protect -i app.exe -o app.protegido.exe
rem Funciona desde cualquier carpeta: expone el paquete vía PYTHONPATH y
rem conserva tu directorio actual (para que las rutas a tu .exe sean relativas
rem a donde estas, no a donde vive la herramienta).
setlocal
set "PYTHONPATH=%~dp0;%PYTHONPATH%"
python -m drmforge %*
if errorlevel 9009 py -3 -m drmforge %*
