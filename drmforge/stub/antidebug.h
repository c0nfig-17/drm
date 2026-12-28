/* Chequeos anti-debug / anti-tamper compartidos.
 *
 * Cada función devuelve: DRMF_CLEAN (0), DRMF_DETECTED (1) o DRMF_ERROR (-1).
 * Son deliberadamente pequeñas y sin estado para poder compilarse tanto en el
 * loader del packer como en libdrmrt. Ninguna tiene efectos colaterales que
 * dejen el proceso en mal estado (en particular, ptrace_self usa un proceso
 * hijo y NO altera el proceso que luego hará execve).
 */
#ifndef DRMF_ANTIDEBUG_H
#define DRMF_ANTIDEBUG_H

#include "drmf_common.h"

/* Debugger adjunto, vía proceso hijo que intenta PTRACE_TRACEME (seguro
 * ante execve posterior). */
int drmf_check_ptrace_self(void);

/* TracerPid != 0 en /proc/self/status. */
int drmf_check_tracerpid(void);

/* Single-stepping detectado por tiempo (RDTSC). threshold en ciclos;
 * si threshold<=0 se usa un valor por defecto conservador. */
int drmf_check_timing_rdtsc(uint64_t threshold);

/* Proceso padre con nombre de debugger conocido (gdb, strace, ...). */
int drmf_check_parent(void);

/* LD_PRELOAD o LD_AUDIT presentes en el entorno. */
int drmf_check_ldpreload(void);

/* Utilidades para libdrmrt --------------------------------------------- */

/* SHA-256 de una región de memoria -> out[32]. */
void drmf_sha256_region(const void *start, size_t len, unsigned char out[32]);

/* Cuenta bytes 0xCC (INT3) en una región. */
size_t drmf_count_int3(const void *start, size_t len);

#endif /* DRMF_ANTIDEBUG_H */
