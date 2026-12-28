/* DRM-Forge — loader stub.
 *
 * Este fichero es GENÉRICO. El packer genera `drmf_gen.h` con:
 *   - material de descifrado (clave ofuscada o estrategia env, nonce, hash),
 *   - configuración de log de runtime,
 *   - la tabla DRMF_STUB_CONTROLS[] de chequeos anti-debug a ejecutar,
 *   - la configuración del control de integridad,
 *   - el payload cifrado embebido vía objcopy (_binary_payload_bin_*).
 *
 * Flujo: log init -> chequeos anti-debug -> política (audit/enforce) ->
 * verificación de integridad -> descifrado en memoria -> execveat.
 *
 * Si algún chequeo bloquea en modo enforce, el payload NUNCA se descifra.
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/stat.h>

#include "drmf_common.h"
#include "antidebug.h"
#include "sha256.h"
#include "chacha20.h"
#include "drmf_log.h"
#include "drmf_gen.h"

extern char **environ;

/* ---- reconstrucción de clave ---------------------------------------- */
static int build_key(uint8_t key[32]) {
#if DRMF_KEY_STRATEGY == 1
    /* estrategia env: la clave llega por variable de entorno en hex (64 chars) */
    const char *h = getenv(DRMF_KEY_ENV_VAR);
    if (!h) return -1;
    size_t n = strlen(h);
    if (n != 64) return -1;
    for (int i = 0; i < 32; i++) {
        unsigned int b;
        char tmp[3] = {h[2 * i], h[2 * i + 1], 0};
        if (sscanf(tmp, "%02x", &b) != 1) return -1;
        key[i] = (uint8_t)b;
    }
    return 0;
#else
    /* estrategia embedded: clave = OBF ^ MASK (ofuscación ligera) */
    for (int i = 0; i < 32; i++) key[i] = DRMF_KEY_OBF[i] ^ DRMF_KEY_MASK[i];
    return 0;
#endif
}

/* ---- terminación sin ejecutar el payload ---------------------------- */
static void terminate(int code) {
    /* No descifra nada. Sale con un código configurable. */
    _exit(code);
}

/* ---- ejecutar un chequeo por id ------------------------------------- */
static int run_check(int module, int param) {
    switch (module) {
        case DRMF_MOD_PTRACE_SELF:  return drmf_check_ptrace_self();
        case DRMF_MOD_TRACERPID:    return drmf_check_tracerpid();
        case DRMF_MOD_TIMING_RDTSC: return drmf_check_timing_rdtsc((uint64_t)param);
        case DRMF_MOD_PARENT:       return drmf_check_parent();
        case DRMF_MOD_LDPRELOAD:    return drmf_check_ldpreload();
        default:                    return DRMF_ERROR;
    }
}

int main(int argc, char **argv) {
    (void)argc;
    DRMF_LOG_INIT(DRMF_LOG_SINK, DRMF_LOG_PATH, DRMF_LOG_LEVEL, DRMF_PROJECT);
    DRMF_LOGI("loader", "arranque");

    int block = 0;          /* detección enforce con refuse/exit -> bloquear */
    int delayed_trip = 0;   /* detección enforce con delayed -> marcar y seguir */
    char trip_mod[64] = "";

    for (int i = 0; i < DRMF_STUB_CONTROLS_N; i++) {
        const drmf_control_t *c = &DRMF_STUB_CONTROLS[i];
        int verdict = run_check(c->module, c->param);
        int acted = 0;
        if (verdict == DRMF_DETECTED && c->mode == DRMF_MODE_ENFORCE) {
            if (c->action == DRMF_ACT_DELAYED) {
                delayed_trip = 1;
                acted = 1;
            } else { /* refuse o exit */
                block = 1;
                acted = 1;
            }
            if (!trip_mod[0])
                strncpy(trip_mod, drmf_module_name(c->module), sizeof(trip_mod) - 1);
        }
        DRMF_LOGR(c->module, verdict, c->mode, c->action, acted, "");
        if (block) {
            DRMF_LOGI("loader", "bloqueo: no se descifra el payload");
            terminate(DRMF_DECOY_EXIT);
        }
    }

    /* payload embebido */
    const uint8_t *enc = (const uint8_t *)_binary_payload_bin_start;
    size_t enc_len = (size_t)(_binary_payload_bin_end - _binary_payload_bin_start);

    /* integridad del payload cifrado */
#if DRMF_INTEGRITY_ENABLED
    uint8_t h[32];
    drmf_sha256(enc, enc_len, h);
    if (memcmp(h, DRMF_PAYLOAD_SHA256, 32) != 0) {
        int acted = (DRMF_INTEGRITY_MODE == DRMF_MODE_ENFORCE);
        DRMF_LOGR(DRMF_MOD_INTEGRITY_PAYLOAD, DRMF_DETECTED,
                         DRMF_INTEGRITY_MODE, DRMF_INTEGRITY_ACTION, acted,
                         "hash del payload no coincide (parcheo en disco)");
        if (acted) terminate(DRMF_DECOY_EXIT);
    } else {
        DRMF_LOGR(DRMF_MOD_INTEGRITY_PAYLOAD, DRMF_CLEAN,
                         DRMF_INTEGRITY_MODE, DRMF_INTEGRITY_ACTION, 0, "");
    }
#endif

    /* descifrado */
    uint8_t key[32];
    if (build_key(key) != 0) {
        DRMF_LOGI("loader", "no se pudo obtener la clave de descifrado");
        terminate(DRMF_DECOY_EXIT);
    }

    uint8_t *plain = (uint8_t *)malloc(enc_len);
    if (!plain) terminate(DRMF_DECOY_EXIT);
    drmf_chacha20_xor(key, DRMF_NONCE, 0, enc, plain, enc_len);
    memset(key, 0, sizeof(key));

    /* sanidad: el resultado debe ser un ELF válido (detecta clave errónea) */
    if (enc_len < 4 || !(plain[0] == 0x7f && plain[1] == 'E' &&
                         plain[2] == 'L' && plain[3] == 'F')) {
        DRMF_LOGI("loader", "payload descifrado no es un ELF valido");
        memset(plain, 0, enc_len);
        terminate(DRMF_DECOY_EXIT);
    }

    /* delayed: dejar marca en el entorno para que libdrmrt (si el payload la
     * enlaza) degrade más tarde. Si no hay libdrmrt, equivale a seguir. */
    if (delayed_trip) {
        setenv("DRMF_TRIP", trip_mod[0] ? trip_mod : "stub", 1);
    }

    /* payload -> memfd -> execveat (nunca toca disco en claro) */
    int fd = memfd_create("", MFD_CLOEXEC);
    if (fd < 0) { memset(plain, 0, enc_len); terminate(DRMF_DECOY_EXIT); }
    size_t off = 0;
    while (off < enc_len) {
        ssize_t w = write(fd, plain + off, enc_len - off);
        if (w <= 0) { memset(plain, 0, enc_len); terminate(DRMF_DECOY_EXIT); }
        off += (size_t)w;
    }
    memset(plain, 0, enc_len);
    free(plain);

    DRMF_LOGI("loader", "payload descifrado, cediendo ejecucion");
    syscall(SYS_execveat, fd, "", argv, environ, AT_EMPTY_PATH);

    /* si execveat falla */
    DRMF_LOGI("loader", "execveat fallo");
    terminate(DRMF_DECOY_EXIT);
    return DRMF_DECOY_EXIT;
}
