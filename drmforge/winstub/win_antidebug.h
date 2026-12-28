/* Suite anti-debug de Windows. Cada chequeo devuelve W_CLEAN/W_DETECTED/W_ERROR.
 * Resuelve las APIs por hash (sin nombres ni IAT). SIN anti-VM. */
#ifndef DRMF_WIN_ANTIDEBUG_H
#define DRMF_WIN_ANTIDEBUG_H
#include "win_common.h"

/* Resuelve las APIs necesarias por hash. Idempotente; se autollama si hace falta. */
void drmf_ad_init(void);

/* Ejecuta el chequeo del módulo indicado (WMOD_*). */
int drmf_ad_run(int module);

#endif
