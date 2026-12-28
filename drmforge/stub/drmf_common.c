#include "drmf_common.h"

const char *drmf_module_name(int module) {
    switch (module) {
        case DRMF_MOD_PTRACE_SELF:       return "ptrace_self";
        case DRMF_MOD_TRACERPID:         return "tracerpid";
        case DRMF_MOD_TIMING_RDTSC:      return "timing_rdtsc";
        case DRMF_MOD_PARENT:            return "parent_check";
        case DRMF_MOD_LDPRELOAD:         return "env_ldpreload";
        case DRMF_MOD_INTEGRITY_PAYLOAD: return "integrity_payload";
        case DRMF_MOD_TRACERPID_POLL:    return "tracerpid_poll";
        case DRMF_MOD_SELF_INTEGRITY:    return "self_integrity";
        case DRMF_MOD_BREAKPOINT_SCAN:   return "breakpoint_scan";
        default:                         return "desconocido";
    }
}

const char *drmf_verdict_name(int verdict) {
    switch (verdict) {
        case DRMF_CLEAN:    return "clean";
        case DRMF_DETECTED: return "detected";
        default:            return "error";
    }
}

const char *drmf_mode_name(int mode) {
    return mode == DRMF_MODE_ENFORCE ? "enforce" : "audit";
}

const char *drmf_action_name(int action) {
    switch (action) {
        case DRMF_ACT_REFUSE:  return "refuse";
        case DRMF_ACT_EXIT:    return "exit";
        case DRMF_ACT_DELAYED: return "delayed";
        default:               return "none";
    }
}
