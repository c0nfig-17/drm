/* libdrmrt-win: protección CONTINUA en proceso para Windows (link-time).
 *
 * Es el equivalente Windows de libdrmrt: se enlaza en el binario del propio
 * compañero (requiere su código fuente). Arranca un hilo que revisa
 * periódicamente señales anti-debug colocadas DESPUÉS del arranque, con un
 * watchdog que detecta que lo maten/suspendan.
 *
 * El loader del packer ya protege ANTES de ejecutar; esto añade protección
 * DURANTE la ejecución. Requiere validación en Windows real.
 */
#ifndef DRMRT_WIN_H
#define DRMRT_WIN_H

#ifdef __cplusplus
extern "C" {
#endif

/* Marca una función como "a vigilar" por el chequeo de auto-integridad. */
#define DRM_WGUARD __attribute__((noinline))

/* Arranca la protección continua. Idempotente. Llámalo al inicio de main()
 * (o enlaza con -Wl,--whole-archive para que el constructor lo haga solo). */
void drm_wrt_init(void);

#ifdef __cplusplus
}
#endif

#endif /* DRMRT_WIN_H */
