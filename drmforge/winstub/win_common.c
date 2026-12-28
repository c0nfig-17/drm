#include "win_common.h"

const char *win_module_name(int module) {
    switch (module) {
        case WMOD_ISDEBUGGERPRESENT: return "win.anti_debug.isdebuggerpresent";
        case WMOD_PEB_BEINGDEBUGGED: return "win.anti_debug.peb_beingdebugged";
        case WMOD_NTGLOBALFLAG:      return "win.anti_debug.ntglobalflag";
        case WMOD_CHECKREMOTE:       return "win.anti_debug.checkremotedebugger";
        case WMOD_NTQ_DEBUGPORT:     return "win.anti_debug.ntq_debugport";
        case WMOD_NTQ_DEBUGFLAGS:    return "win.anti_debug.ntq_debugflags";
        case WMOD_NTQ_DEBUGOBJECT:   return "win.anti_debug.ntq_debugobject";
        case WMOD_HARDWARE_BP:       return "win.anti_debug.hardware_bp";
        case WMOD_TIMING:            return "win.anti_debug.timing_rdtsc";
        case WMOD_MODULE_SCAN:       return "win.anti_debug.module_scan";
        case WMOD_INTEGRITY_PAYLOAD: return "win.integrity_payload";
        case WMOD_SELF_CHECKSUM:     return "win.self_checksum";
        case WMOD_DEBUGGER_POLL:     return "win.runtime.debugger_poll";
        case WMOD_SELF_INTEGRITY:    return "win.runtime.self_integrity";
        case WMOD_HARDWARE_BP_POLL:  return "win.runtime.hardware_bp_poll";
        case WMOD_THREAD_WATCHDOG:   return "win.runtime.thread_watchdog";
        default:                     return "unknown";
    }
}

const char *win_verdict_name(int verdict) {
    switch (verdict) {
        case W_CLEAN:    return "clean";
        case W_DETECTED: return "detected";
        default:         return "error";
    }
}

const char *win_mode_name(int mode) {
    return mode == WMODE_ENFORCE ? "enforce" : "audit";
}

const char *win_action_name(int action) {
    switch (action) {
        case WACT_EXIT:    return "exit";
        case WACT_DELAYED: return "delayed";
        default:           return "refuse";
    }
}
