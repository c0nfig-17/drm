/* libdrmrt — protección continua en proceso para DRM-Forge.
 *
 * Uso mínimo: enlaza la librería y listo. Un constructor arranca la
 * vigilancia automáticamente antes de main():
 *
 *     gcc miapp.c -L. -ldrmrt -lpthread -o miapp
 *
 * Opcionalmente, marca tus funciones sensibles para que entren en la región
 * vigilada por auto-integridad y escaneo de breakpoints:
 *
 *     int DRM_GUARD validar_licencia(...) { ... }
 *
 * y, si prefieres control explícito, puedes llamar a drm_rt_init() tú mismo
 * (es idempotente).
 */
#ifndef DRMRT_H
#define DRMRT_H

#ifdef __cplusplus
extern "C" {
#endif

/* Coloca una función en la sección vigilada (auto-integridad / breakpoints). */
#define DRM_GUARD __attribute__((section("drmf_text"), noinline))

/* Arranca la vigilancia. Idempotente; el constructor ya la llama. */
void drm_rt_init(void);

#ifdef __cplusplus
}
#endif

#endif /* DRMRT_H */
