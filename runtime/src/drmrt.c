/* libdrmrt — motor de protección continua en proceso.
 *
 * Arranca (vía constructor) un hilo que ejecuta periódicamente los controles
 * de runtime configurados: vigilancia de debugger (TracerPid), auto-integridad
 * de la sección vigilada en RAM y escaneo de breakpoints software.
 *
 * Honestidad: la auto-integridad y el escaneo detectan manipulación DESPUÉS
 * del arranque (hooks en caliente, breakpoints, ptrace tardío). El parcheo
 * previo del fichero lo cubre la integridad del payload del packer.
 */
#define _GNU_SOURCE
#include "drmrt.h"

#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "drmf_common.h"
#include "antidebug.h"
#include "drmf_log.h"
/* Include entre ángulos: así se resuelve por los -I (primero el build_dir con
 * la config generada por `genlib`), y NO por el directorio de este fichero
 * —que contiene el drmrt_gen.h por defecto solo para el Makefile directo—. */
#include <drmrt_gen.h>

/* Límites de la sección vigilada (los provee el enlazador para la sección
 * "drmf_text", donde viven las funciones marcadas con DRM_GUARD y algunas
 * funciones críticas de esta propia librería). */
extern const unsigned char __start_drmf_text[];
extern const unsigned char __stop_drmf_text[];

#define GUARD __attribute__((section("drmf_text"), noinline))

static unsigned char g_baseline_hash[32];
static size_t g_baseline_int3;
static int g_have_baseline;
static long g_trip_at_ms;   /* 0 = sin degradación programada */
static pthread_once_t g_once = PTHREAD_ONCE_INIT;

static long now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static size_t guarded_len(void) {
    return (size_t)(__stop_drmf_text - __start_drmf_text);
}

/* Programa una degradación diferida: salir tras un retardo pseudo-aleatorio,
 * para desacoplar la causa (detección) del efecto (fallo). */
static void schedule_delayed(void) {
    if (g_trip_at_ms) return;  /* ya programada */
    unsigned int seed = (unsigned int)(now_ms() ^ (long)getpid());
    int delay = 5000 + (int)(rand_r(&seed) % 15000);  /* 5..20 s */
    g_trip_at_ms = now_ms() + delay;
}

static void GUARD react(int module, int mode, int action, const char *detail) {
    int acted = (mode == DRMF_MODE_ENFORCE);
    DRMF_LOGR(module, DRMF_DETECTED, mode, action, acted, detail);
    if (mode != DRMF_MODE_ENFORCE) return;  /* audit: solo log */
    if (action == DRMF_ACT_EXIT) {
        _exit(DRMRT_DECOY_EXIT);
    } else if (action == DRMF_ACT_DELAYED) {
        schedule_delayed();
    }
}

static void GUARD run_tick(void) {
    for (int i = 0; i < DRMRT_CONTROLS_N; i++) {
        const drmf_control_t *c = &DRMRT_CONTROLS[i];
        switch (c->module) {
            case DRMF_MOD_TRACERPID_POLL: {
                int v = drmf_check_tracerpid();
                if (v == DRMF_DETECTED)
                    react(c->module, c->mode, c->action, "debugger adjunto tras el arranque");
                else
                    DRMF_LOGR(c->module, v, c->mode, c->action, 0, "");
                break;
            }
            case DRMF_MOD_SELF_INTEGRITY: {
                if (g_have_baseline && guarded_len() > 0) {
                    unsigned char h[32];
                    drmf_sha256_region(__start_drmf_text, guarded_len(), h);
                    if (memcmp(h, g_baseline_hash, 32) != 0)
                        react(c->module, c->mode, c->action, "codigo vigilado modificado en RAM");
                    else
                        DRMF_LOGR(c->module, DRMF_CLEAN, c->mode, c->action, 0, "");
                }
                break;
            }
            case DRMF_MOD_BREAKPOINT_SCAN: {
                if (g_have_baseline && guarded_len() > 0) {
                    size_t n = drmf_count_int3(__start_drmf_text, guarded_len());
                    if (n > g_baseline_int3)
                        react(c->module, c->mode, c->action, "breakpoints software (0xCC) nuevos");
                    else
                        DRMF_LOGR(c->module, DRMF_CLEAN, c->mode, c->action, 0, "");
                }
                break;
            }
            default:
                break;
        }
    }
    if (g_trip_at_ms && now_ms() >= g_trip_at_ms) {
        _exit(DRMRT_DECOY_EXIT);
    }
}

static void *watch_thread(void *arg) {
    (void)arg;
    long tick = DRMRT_TICK_MS;
    if (tick < 100) tick = 100;
    for (;;) {
        struct timespec ts = {tick / 1000, (tick % 1000) * 1000000L};
        nanosleep(&ts, NULL);
        run_tick();
    }
    return NULL;
}

static void do_init(void) {
    DRMF_LOG_INIT(DRMRT_LOG_SINK, DRMRT_LOG_PATH, DRMRT_LOG_LEVEL, DRMRT_PROJECT);

    /* Línea base de la región vigilada, tomada al arranque (se asume limpia). */
    if (guarded_len() > 0) {
        drmf_sha256_region(__start_drmf_text, guarded_len(), g_baseline_hash);
        g_baseline_int3 = drmf_count_int3(__start_drmf_text, guarded_len());
        g_have_baseline = 1;
    }

    /* Marca de degradación diferida dejada por el loader del packer. */
    const char *trip = getenv("DRMF_TRIP");
    if (trip && trip[0]) {
        DRMF_LOGI("runtime", "marca DRMF_TRIP heredada del loader");
        schedule_delayed();
        unsetenv("DRMF_TRIP");
    }

    DRMF_LOGI("runtime", "vigilancia iniciada");

    pthread_t th;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    pthread_create(&th, &attr, watch_thread, NULL);
    pthread_attr_destroy(&attr);
}

void drm_rt_init(void) {
    pthread_once(&g_once, do_init);
}

__attribute__((constructor))
static void drmrt_ctor(void) {
    drm_rt_init();
}
