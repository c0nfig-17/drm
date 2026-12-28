/* libdrmrt-win: hilo de vigilancia + watchdog. Reutiliza la suite anti-debug
 * del packer (APIs resueltas por hash). Config inyectada en drmrt_win_gen.h por
 * 'drm genlib-win'. SIN anti-VM. */
#include <windows.h>
#include <intrin.h>
#include "drmrt_win.h"
#include "win_common.h"
#include "win_antidebug.h"
#include "drmrt_win_gen.h"   /* DRMRT_* : controles, intervalo, acciones */

static volatile LONG g_started = 0;
static volatile LONG g_heartbeat = 0;   /* lo incrementa el hilo de vigilancia */

static void react(int action) {
    if (action == WACT_DELAYED) {
        /* desacopla causa y efecto: marca el entorno; el resto del binario
         * (o el loader en una re-ejecución) puede degradarse más tarde. */
        SetEnvironmentVariableA("DRMF_TRIP", "1");
        return;
    }
    ExitProcess((UINT)DRMRT_EXIT_CODE);  /* WACT_EXIT */
}

/* huella simple de una región de código, para detectar parcheo en caliente */
static unsigned long region_hash(const unsigned char *p, size_t n) {
    unsigned long h = 2166136261UL;
    for (size_t i = 0; i < n; i++) { h ^= p[i]; h *= 16777619UL; }
    return h;
}

static DWORD WINAPI watch_thread(LPVOID arg) {
    (void)arg;
    drmf_ad_init();

    unsigned long baseline = 0;
#if DRMRT_SELF_INTEGRITY
    baseline = region_hash((const unsigned char *)(void *)&drm_wrt_init,
                           DRMRT_INTEGRITY_BYTES);
#endif

    for (;;) {
        InterlockedIncrement(&g_heartbeat);

#if DRMRT_DEBUGGER_POLL
        /* subconjunto representativo y fiable de señales anti-debug */
        if (drmf_ad_run(WMOD_PEB_BEINGDEBUGGED) == W_DETECTED ||
            drmf_ad_run(WMOD_NTQ_DEBUGPORT) == W_DETECTED ||
            drmf_ad_run(WMOD_NTQ_DEBUGOBJECT) == W_DETECTED)
            react(DRMRT_DEBUGGER_ACTION);
#endif
#if DRMRT_HARDWARE_BP_POLL
        if (drmf_ad_run(WMOD_HARDWARE_BP) == W_DETECTED)
            react(DRMRT_HARDWARE_BP_ACTION);
#endif
#if DRMRT_SELF_INTEGRITY
        if (region_hash((const unsigned char *)(void *)&drm_wrt_init,
                        DRMRT_INTEGRITY_BYTES) != baseline)
            react(DRMRT_SELF_INTEGRITY_ACTION);
#endif
        Sleep(DRMRT_INTERVAL_MS);
    }
    return 0;
}

#if DRMRT_THREAD_WATCHDOG
static DWORD WINAPI watchdog_thread(LPVOID arg) {
    (void)arg;
    LONG last = -1;
    for (;;) {
        Sleep(DRMRT_INTERVAL_MS * 3);
        LONG now = g_heartbeat;
        if (now == last) react(DRMRT_THREAD_WATCHDOG_ACTION);  /* hilo parado */
        last = now;
    }
    return 0;
}
#endif

void drm_wrt_init(void) {
    if (InterlockedExchange(&g_started, 1)) return;  /* una sola vez */
    HANDLE h = CreateThread(NULL, 0, watch_thread, NULL, 0, NULL);
    if (h) CloseHandle(h);
#if DRMRT_THREAD_WATCHDOG
    HANDLE w = CreateThread(NULL, 0, watchdog_thread, NULL, 0, NULL);
    if (w) CloseHandle(w);
#endif
}

/* Constructor: arranca aunque el usuario no llame a drm_wrt_init(), SIEMPRE que
 * el objeto no sea descartado por el enlazador (usar -Wl,--whole-archive). */
__attribute__((constructor))
static void drmrt_win_ctor(void) { drm_wrt_init(); }
