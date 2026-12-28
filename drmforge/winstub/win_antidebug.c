/* Anti-debug Windows x64. Técnicas estándar y documentadas; sin anti-VM, sin
 * evasión de EDR, sin inyección. Solo observa el propio proceso. */
#include <windows.h>
#include <intrin.h>
#include <string.h>
#include "win_antidebug.h"
#include "win_resolve.h"
#include "win_obf.h"
#include "win_hashes.h"

/* Clases de NtQueryInformationProcess */
#define DRMF_ProcessDebugPort          7
#define DRMF_ProcessDebugObjectHandle  0x1e
#define DRMF_ProcessDebugFlags         0x1f

#define DRMF_CUR_PROCESS ((HANDLE)(LONG_PTR)-1)
#define DRMF_CUR_THREAD  ((HANDLE)(LONG_PTR)-2)

typedef LONG (WINAPI *NtQIP_t)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef LONG (WINAPI *NtGetCtx_t)(HANDLE, PCONTEXT);
typedef BOOL (WINAPI *IsDbg_t)(void);
typedef BOOL (WINAPI *ChkRemote_t)(HANDLE, PBOOL);

static NtQIP_t     p_NtQIP;
static NtGetCtx_t  p_NtGetCtx;
static IsDbg_t     p_IsDbg;
static ChkRemote_t p_ChkRemote;
static int         g_inited;

void drmf_ad_init(void) {
    void *ntdll = drmf_get_module(DRMF_H_MOD_NTDLL_DLL);
    void *k32 = drmf_get_module(DRMF_H_MOD_KERNEL32_DLL);
    if (ntdll) {
        p_NtQIP = (NtQIP_t)drmf_get_proc(ntdll, DRMF_H_NtQueryInformationProcess);
        p_NtGetCtx = (NtGetCtx_t)drmf_get_proc(ntdll, DRMF_H_NtGetContextThread);
    }
    if (k32) {
        p_IsDbg = (IsDbg_t)drmf_get_proc(k32, DRMF_H_IsDebuggerPresent);
        p_ChkRemote = (ChkRemote_t)drmf_get_proc(k32, DRMF_H_CheckRemoteDebuggerPresent);
    }
    g_inited = 1;
}

static int chk_isdbg(void) {
    if (!p_IsDbg) return W_ERROR;
    return p_IsDbg() ? W_DETECTED : W_CLEAN;
}

static int chk_peb(void) {
    return drmf_peb_being_debugged() ? W_DETECTED : W_CLEAN;
}

static int chk_ntglobalflag(void) {
    /* FLG_HEAP_ENABLE_TAIL_CHECK|FREE_CHECK|VALIDATE_PARAMETERS = 0x70, que el
     * cargador activa cuando el proceso se crea bajo un depurador. */
    unsigned long f = drmf_peb_ntglobalflag();
    return (f & 0x70) ? W_DETECTED : W_CLEAN;
}

static int chk_checkremote(void) {
    if (!p_ChkRemote) return W_ERROR;
    BOOL present = FALSE;
    if (!p_ChkRemote(DRMF_CUR_PROCESS, &present)) return W_ERROR;
    return present ? W_DETECTED : W_CLEAN;
}

static int chk_debugport(void) {
    if (!p_NtQIP) return W_ERROR;
    ULONG_PTR port = 0;
    if (p_NtQIP(DRMF_CUR_PROCESS, DRMF_ProcessDebugPort, &port, sizeof(port), NULL) < 0)
        return W_ERROR;
    return port ? W_DETECTED : W_CLEAN;
}

static int chk_debugflags(void) {
    if (!p_NtQIP) return W_ERROR;
    ULONG flags = 0;
    if (p_NtQIP(DRMF_CUR_PROCESS, DRMF_ProcessDebugFlags, &flags, sizeof(flags), NULL) < 0)
        return W_ERROR;
    /* 0 => NoDebugInherit limpio => hay depurador */
    return (flags == 0) ? W_DETECTED : W_CLEAN;
}

static int chk_debugobject(void) {
    if (!p_NtQIP) return W_ERROR;
    HANDLE h = NULL;
    if (p_NtQIP(DRMF_CUR_PROCESS, DRMF_ProcessDebugObjectHandle, &h, sizeof(h), NULL) < 0)
        return W_ERROR;
    return h ? W_DETECTED : W_CLEAN;
}

static int chk_hwbp(void) {
    if (!p_NtGetCtx) return W_ERROR;
    CONTEXT ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    if (p_NtGetCtx(DRMF_CUR_THREAD, &ctx) < 0) return W_ERROR;
    if (ctx.Dr0 || ctx.Dr1 || ctx.Dr2 || ctx.Dr3 || (ctx.Dr7 & 0xff))
        return W_DETECTED;
    return W_CLEAN;
}

static int chk_timing(void) {
    /* mínimo de varias lecturas consecutivas de rdtsc: normalmente decenas de
     * ciclos; bajo single-step cada instrucción atrapa y el mínimo se dispara. */
    unsigned long long best = ~0ULL;
    for (int i = 0; i < 16; i++) {
        unsigned long long a = __rdtsc();
        unsigned long long b = __rdtsc();
        unsigned long long d = b - a;
        if (d < best) best = d;
    }
    return (best > 0x4000ULL) ? W_DETECTED : W_CLEAN;
}

static int chk_module_scan(void) {
    /* "frida" ofuscado (XOR 0x5a) para no dejar el literal en claro. */
    static const unsigned char F[] = {
        'f' ^ 0x5a, 'r' ^ 0x5a, 'i' ^ 0x5a, 'd' ^ 0x5a, 'a' ^ 0x5a
    };
    char needle[8];
    drmf_deob(needle, F, sizeof(F), 0x5a);
    return drmf_any_module_contains(needle) ? W_DETECTED : W_CLEAN;
}

int drmf_ad_run(int module) {
    if (!g_inited) drmf_ad_init();
    switch (module) {
        case WMOD_ISDEBUGGERPRESENT: return chk_isdbg();
        case WMOD_PEB_BEINGDEBUGGED: return chk_peb();
        case WMOD_NTGLOBALFLAG:      return chk_ntglobalflag();
        case WMOD_CHECKREMOTE:       return chk_checkremote();
        case WMOD_NTQ_DEBUGPORT:     return chk_debugport();
        case WMOD_NTQ_DEBUGFLAGS:    return chk_debugflags();
        case WMOD_NTQ_DEBUGOBJECT:   return chk_debugobject();
        case WMOD_HARDWARE_BP:       return chk_hwbp();
        case WMOD_TIMING:            return chk_timing();
        case WMOD_MODULE_SCAN:       return chk_module_scan();
        default:                     return W_ERROR;
    }
}
