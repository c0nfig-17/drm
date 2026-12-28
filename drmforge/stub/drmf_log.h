/* Logging de runtime (loader y libdrmrt). Escribe JSONL: una línea JSON por
 * evento, con el MISMO vocabulario que el log de build (ver logging_util.py),
 * para que el panel los pinte igual.
 */
#ifndef DRMF_LOG_H
#define DRMF_LOG_H

#include "drmf_common.h"

/* Inicializa el logger. sink: DRMF_SINK_*. project: nombre del proyecto. */
void drmf_log_init(int sink, const char *path, int level, const char *project);

/* Registra el resultado de un chequeo. */
void drmf_log_runtime(int module, int verdict, int mode, int action,
                      int acted, const char *detail);

/* Evento informativo libre (p.ej. "loader arrancado", "payload descifrado"). */
void drmf_log_info(const char *stage, const char *detail);

/* Envoltorios que los llamantes (loader, libdrmrt) deben usar. En modo
 * DRMF_SILENT (logging de runtime desactivado) se compilan a nada, de modo
 * que ni los literales de texto ni los nombres de proyecto quedan en el
 * binario final. Combinado con -ffunction-sections --gc-sections, el código
 * de logging se elimina por completo. */
#ifdef DRMF_SILENT
#  define DRMF_LOG_INIT(sink, path, level, project) ((void)0)
#  define DRMF_LOGI(stage, detail) ((void)0)
#  define DRMF_LOGR(m, v, mo, a, ac, d) ((void)0)
#else
#  define DRMF_LOG_INIT(sink, path, level, project) \
       drmf_log_init((sink), (path), (level), (project))
#  define DRMF_LOGI(stage, detail) drmf_log_info((stage), (detail))
#  define DRMF_LOGR(m, v, mo, a, ac, d) \
       drmf_log_runtime((m), (v), (mo), (a), (ac), (d))
#endif

#endif /* DRMF_LOG_H */
