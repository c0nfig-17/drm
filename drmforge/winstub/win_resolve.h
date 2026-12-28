/* Resolución de módulos/APIs por hash recorriendo el PEB y la tabla de
 * exports, para no dejar nombres de API ni IAT en el binario. Windows x64. */
#ifndef DRMF_WIN_RESOLVE_H
#define DRMF_WIN_RESOLVE_H
#include <stdint.h>

/* Base de un módulo ya cargado, por hash de su nombre (MAYÚSCULAS). NULL si no. */
void *drmf_get_module(uint32_t module_hash_upper);

/* Dirección de un export por hash de su nombre (resuelve forwarders a módulos
 * ya cargados). NULL si no se encuentra. */
void *drmf_get_proc(void *module_base, uint32_t name_hash);

/* Lecturas directas del PEB (sin API, no hookeables a nivel de API). */
int drmf_peb_being_debugged(void);     /* PEB->BeingDebugged */
unsigned long drmf_peb_ntglobalflag(void);  /* PEB->NtGlobalFlag */

/* Recorre los módulos cargados y devuelve 1 si alguno casa con alguno de los
 * hashes (MAYÚSCULAS) dados (p.ej. DLLs de instrumentación inyectadas). */
int drmf_any_module_matches(const uint32_t *hashes, int n);

/* 1 si algún módulo cargado contiene (insensible a caso) el needle ASCII en su
 * nombre base. Robusto frente a nombres versionados (frida-agent-64.dll ...). */
int drmf_any_module_contains(const char *needle_ascii);

/* Fija PEB->ImageBaseAddress (para que GetModuleHandle(NULL) y los recursos
 * apunten al payload tras mapearlo en memoria). */
void drmf_set_peb_image_base(void *base);

#endif
