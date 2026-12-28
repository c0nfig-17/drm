/* Logging de runtime del loader Windows. JSONL, mismo esquema que el de Linux
 * (drmf_log) y que logging_util.py, para que el panel lo pinte igual. */
#ifndef DRMF_WIN_LOG_H
#define DRMF_WIN_LOG_H
#include "win_common.h"

void win_log_init(int sink, const char *path, int level, const char *project);
void win_log_runtime(int module, int verdict, int mode, int action,
                     int acted, const char *detail);
void win_log_info(const char *stage, const char *detail);

/* En DRMF_SILENT se compilan a nada: ni literales ni nombre de proyecto quedan
 * en el binario (con -ffunction-sections --gc-sections el logging desaparece). */
#ifdef DRMF_SILENT
#  define DRMF_LOG_INIT(s, p, l, pj) ((void)0)
#  define DRMF_LOGI(st, d)           ((void)0)
#  define DRMF_LOGR(m, v, mo, a, ac, d) ((void)0)
#else
#  define DRMF_LOG_INIT(s, p, l, pj) win_log_init((s), (p), (l), (pj))
#  define DRMF_LOGI(st, d)           win_log_info((st), (d))
#  define DRMF_LOGR(m, v, mo, a, ac, d) win_log_runtime((m), (v), (mo), (a), (ac), (d))
#endif

#endif
