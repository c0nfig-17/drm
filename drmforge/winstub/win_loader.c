/* Loader del packer Windows. Flujo:
 *   init log -> chequeos anti-debug configurados -> política (audit/enforce)
 *   -> descifrado AEAD autenticado -> comprobación MZ -> ejecución del payload.
 * La configuración (controles, claves, modo) la inyecta pack_win.py en win_gen.h.
 */
#include <windows.h>
#include <string.h>

#include "win_common.h"
#include "win_antidebug.h"
#include "win_log.h"
#include "win_exec.h"
#include "../stub/aead.h"
#include "win_gen.h"

/* payload cifrado embebido por objcopy (ciphertext; el tag va en DRMF_TAG) */
extern const unsigned char _binary_payload_bin_start[];
extern const unsigned char _binary_payload_bin_end[];

static void reconstruct_key(unsigned char key[32]) {
    for (int i = 0; i < 32; i++) key[i] = DRMF_KEY_OBF[i] ^ DRMF_KEY_MASK[i];
}

/* 1 => abortar ya (refuse/exit) */
static int apply_policy(const win_control_t *c, int verdict, int *acted) {
    *acted = 0;
    if (c->mode == WMODE_AUDIT) return 0;
    if (verdict != W_DETECTED) return 0;
    if (c->action == WACT_DELAYED) {
        SetEnvironmentVariableA("DRMF_TRIP", "1");
        *acted = 1;
        return 0;
    }
    /* refuse / exit: no ejecutar el payload */
    *acted = 1;
    return 1;
}

int main(void) {
    DRMF_LOG_INIT(DRMF_LOG_SINK, DRMF_LOG_PATH, DRMF_LOG_LEVEL, DRMF_PROJECT);
    DRMF_LOGI("loader", "arrancado");

    drmf_ad_init();

    for (int i = 0; i < DRMF_WIN_CONTROLS_N; i++) {
        const win_control_t *c = &DRMF_WIN_CONTROLS[i];
        int verdict = drmf_ad_run(c->module);
        int acted = 0;
        int abort_now = apply_policy(c, verdict, &acted);
        DRMF_LOGR(c->module, verdict, c->mode, c->action, acted, "");
        if (abort_now) {
            DRMF_LOGI("policy", "abortado antes de descifrar");
            ExitProcess(1);
        }
    }

    /* --- descifrado AEAD autenticado --- */
    size_t ct_len = (size_t)(_binary_payload_bin_end - _binary_payload_bin_start);
    unsigned char *plain = (unsigned char *)VirtualAlloc(NULL, ct_len ? ct_len : 1,
                               MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!plain) {
        DRMF_LOGI("decrypt", "sin memoria");
        ExitProcess(2);
    }
    unsigned char key[32];
    reconstruct_key(key);
    int ok = drmf_aead_decrypt(key, DRMF_NONCE, _binary_payload_bin_start, ct_len,
                               DRMF_AAD, DRMF_AAD_LEN, DRMF_TAG, plain);
    SecureZeroMemory(key, sizeof(key));
    if (ok != 0) {
        /* MAC inválido: clave errónea o payload manipulado */
        DRMF_LOGR(WMOD_INTEGRITY_PAYLOAD, W_DETECTED, WMODE_ENFORCE, WACT_EXIT, 1,
                  "aead mac fallo");
        SecureZeroMemory(plain, ct_len);
        VirtualFree(plain, 0, MEM_RELEASE);
        ExitProcess(3);
    }
    DRMF_LOGR(WMOD_INTEGRITY_PAYLOAD, W_CLEAN, WMODE_ENFORCE, WACT_EXIT, 0, "aead ok");

    if (ct_len < 2 || plain[0] != 'M' || plain[1] != 'Z') {
        DRMF_LOGI("payload", "no es un PE (sin MZ)");
        SecureZeroMemory(plain, ct_len);
        VirtualFree(plain, 0, MEM_RELEASE);
        ExitProcess(4);
    }

    int used_memory = 0;
    DRMF_LOGI("exec", "lanzando payload");
    int rc = drmf_run_pe(plain, ct_len, DRMF_RUN_MODE, &used_memory);
    DRMF_LOGI("exec", used_memory ? "via memoria" : "via tempfile");

    /* si drmf_run_pe retorna (típico en tempfile; en memoria rara vez) */
    SecureZeroMemory(plain, ct_len);
    VirtualFree(plain, 0, MEM_RELEASE);
    return rc;
}
