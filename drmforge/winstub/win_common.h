/* Definiciones compartidas del loader/runtime de Windows.
 * Mantiene el MISMO vocabulario de log que la versión Linux (clean/detected/
 * error, audit/enforce, refuse/exit/delayed) para que el panel los pinte igual.
 */
#ifndef DRMF_WIN_COMMON_H
#define DRMF_WIN_COMMON_H

#include <stdint.h>
#include <stddef.h>

#define DRMF_LOG_SCHEMA 1

/* Modos */
enum { WMODE_AUDIT = 0, WMODE_ENFORCE = 1 };
/* Acciones (enforce) */
enum { WACT_REFUSE = 0, WACT_EXIT = 1, WACT_DELAYED = 2 };
/* Veredictos */
enum { W_CLEAN = 0, W_DETECTED = 1, W_ERROR = -1 };
/* Sinks de log */
enum { WSINK_NONE = 0, WSINK_STDERR = 1, WSINK_FILE = 2, WSINK_DEBUG = 3 };
/* Niveles */
enum { WLVL_DEBUG = 0, WLVL_INFO = 1, WLVL_WARN = 2, WLVL_ERROR = 3 };

/* Identificadores de módulo (coinciden con los ids del catálogo en config.py) */
enum {
    WMOD_ISDEBUGGERPRESENT = 1,
    WMOD_PEB_BEINGDEBUGGED,
    WMOD_NTGLOBALFLAG,
    WMOD_CHECKREMOTE,
    WMOD_NTQ_DEBUGPORT,
    WMOD_NTQ_DEBUGFLAGS,
    WMOD_NTQ_DEBUGOBJECT,
    WMOD_HARDWARE_BP,
    WMOD_TIMING,
    WMOD_MODULE_SCAN,
    WMOD_INTEGRITY_PAYLOAD,
    WMOD_SELF_CHECKSUM,
    /* runtime continuo */
    WMOD_DEBUGGER_POLL,
    WMOD_SELF_INTEGRITY,
    WMOD_HARDWARE_BP_POLL,
    WMOD_THREAD_WATCHDOG
};

typedef struct {
    int module;
    int mode;
    int action;
    int param;
} win_control_t;

const char *win_module_name(int module);
const char *win_verdict_name(int verdict);
const char *win_mode_name(int mode);
const char *win_action_name(int action);

#endif /* DRMF_WIN_COMMON_H */
