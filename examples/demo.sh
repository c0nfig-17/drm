#!/usr/bin/env bash
# Demo end-to-end de DRM-Forge. Ejecuta desde la raíz del repo:  ./examples/demo.sh
set -euo pipefail
cd "$(dirname "$0")/.."
DRM=./drm
OUT=build-demo
rm -rf "$OUT"; mkdir -p "$OUT"
c(){ printf "\n\033[1;36m== %s ==\033[0m\n" "$1"; }
have_strace=$(command -v strace >/dev/null 2>&1 && echo 1 || echo 0)

c "1. Compilar el binario de ejemplo (el 'software del cliente')"
gcc -O2 -o "$OUT/agente" examples/hello.c
echo "original:"; "$OUT/agente" 42

c "2. Configuración (producción: enforce + silencioso)"
$DRM init -o "$OUT/drm.yaml" --project ACME-FleetAgent --force
# apagar el log de runtime para modo producción silencioso
python3 - "$OUT/drm.yaml" <<'PY'
import sys,yaml
p=sys.argv[1]; d=yaml.safe_load(open(p)); d["log"]["runtime"]["enabled"]=False
yaml.safe_dump(d,open(p,"w"),sort_keys=False,allow_unicode=True)
print("  -> log.runtime desactivado (silencioso)")
PY

c "3. Proteger"
$DRM protect -c "$OUT/drm.yaml" -i "$OUT/agente" -o "$OUT/agente.protected" --build-log "$OUT/build.json"

c "4. El protegido se ejecuta IGUAL que el original"
"$OUT/agente.protected" 42

c "5. El secreto ya no está en claro"
if strings "$OUT/agente.protected" | grep -qi CONFIDENCIAL; then
  echo "  FUGA (no debería)"; else echo "  'CONFIDENCIAL' no aparece en el binario protegido ✓"; fi
echo "  símbolos del payload: $(nm "$OUT/agente.protected" 2>&1 | grep -c propietary_transform) (0 = ocultos)"

if [ "$have_strace" = 1 ]; then
c "6. Bajo un depurador (strace) NO descifra el payload"
set +e; strace -f -o /dev/null "$OUT/agente.protected" 42 >/dev/null 2>&1; echo "  exit=$? (!=0 => bloqueado, sin ejecutar el payload)"; set -e
fi

c "7. Modo AUDITORÍA: valida sin romper (solo logea qué saltaría)"
cp "$OUT/drm.yaml" "$OUT/drm-audit.yaml"
python3 - "$OUT/drm-audit.yaml" <<'PY'
import sys,yaml
p=sys.argv[1]; d=yaml.safe_load(open(p))
d["defaults"]["mode"]="audit"
for c in d["controls"].values():
    if "mode" in c: c["mode"]="audit"
d["log"]["runtime"]={"enabled":True,"sink":"file","path":"build-demo/rt.jsonl","level":"info"}
yaml.safe_dump(d,open(p,"w"),sort_keys=False,allow_unicode=True)
PY
$DRM protect -c "$OUT/drm-audit.yaml" -i "$OUT/agente" -o "$OUT/agente.audit" -q
if [ "$have_strace" = 1 ]; then
  rm -f "$OUT/rt.jsonl"
  strace -f -o /dev/null "$OUT/agente.audit" 42 >/dev/null 2>&1 || true
  echo "  (ejecutó pese a strace: audit no interfiere). Detecciones registradas:"
  python3 -c "import json;[print('   -',e['module'],e.get('verdict'),'acted='+str(e.get('acted'))) for e in (json.loads(l) for l in open('$OUT/rt.jsonl') if l.strip()) if e.get('verdict')=='detected']"
fi

c "8. Protección continua: libdrmrt (opcional, link-time)"
$DRM genlib -c "$OUT/drm.yaml" -o "$OUT/libdrmrt.a" --include-dir "$OUT" -q
cat > "$OUT/app.c" <<'EOF'
#include <unistd.h>
#include "drmrt.h"
int DRM_GUARD check_license(int k){ return (k*2654435761u)&0xffff; }
int main(void){ drm_rt_init(); for(int i=0;i<3;i++){ (void)check_license(i); sleep(1);} return 0; }
EOF
gcc "$OUT/app.c" -I"$OUT" -L"$OUT" -ldrmrt -lpthread -o "$OUT/app"
echo "  app enlazada. run normal:"; timeout 6 "$OUT/app" && echo "    exit=0 ✓"
if [ "$have_strace" = 1 ]; then
  set +e; timeout 6 strace -f -o /dev/null "$OUT/app" >/dev/null 2>&1; echo "    bajo strace exit=$? (!=0 => cortó al detectar el debugger)"; set -e
fi

printf "\n\033[1;32mDemo completada.\033[0m Artefactos en %s/\n" "$OUT"
