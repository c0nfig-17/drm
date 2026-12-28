/* Definiciones compartidas entre el loader (packer) y libdrmrt (runtime). */
#ifndef DRMF_COMMON_H
#define DRMF_COMMON_H

#include <stddef.h>
#include <stdint.h>

/* Versión del esquema del log (coincide con LOG_SCHEMA en version.py). */
#define DRMF_LOG_SCHEMA 1

/* Identificadores de módulo (coinciden con los ids del catálogo en config.py) */
enum {
    DRMF_MOD_PTRACE_SELF = 1,
    DRMF_MOD_TRACERPID,
    DRMF_MOD_TIMING_RDTSC,
    DRMF_MOD_PARENT,
    DRMF_MOD_LDPRELOAD,
    DRMF_MOD_INTEGRITY_PAYLOAD,
    DRMF_MOD_TRACERPID_POLL,
    DRMF_MOD_SELF_INTEGRITY,
    DRMF_MOD_BREAKPOINT_SCAN
};

/* Modo de operación de un control */
enum { DRMF_MODE_AUDIT = 0, DRMF_MODE_ENFORCE = 1 };

/* Acción en modo enforce al detectar */
enum { DRMF_ACT_REFUSE = 0, DRMF_ACT_EXIT = 1, DRMF_ACT_DELAYED = 2 };

/* Veredicto de un chequeo */
enum { DRMF_CLEAN = 0, DRMF_DETECTED = 1, DRMF_ERROR = -1 };

/* Sink de log runtime */
enum { DRMF_SINK_NONE = 0, DRMF_SINK_STDERR = 1, DRMF_SINK_FILE = 2 };

/* Niveles de log (menor = más verboso) */
enum { DRMF_LVL_DEBUG = 0, DRMF_LVL_INFO = 1, DRMF_LVL_WARN = 2, DRMF_LVL_ERROR = 3 };

typedef struct {
    int module;   /* DRMF_MOD_* */
    int mode;     /* DRMF_MODE_* */
    int action;   /* DRMF_ACT_* */
    int param;    /* uso específico (p.ej. interval_ms) */
} drmf_control_t;

const char *drmf_module_name(int module);
const char *drmf_verdict_name(int verdict);
const char *drmf_mode_name(int mode);
const char *drmf_action_name(int action);

#endif /* DRMF_COMMON_H */
