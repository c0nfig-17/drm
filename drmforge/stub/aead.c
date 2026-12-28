#include "aead.h"
#include "chacha20.h"
#include "poly1305.h"
#include <string.h>

static void u64le(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; i++) { p[i] = (uint8_t)(v & 0xff); v >>= 8; }
}

static int ct_eq(const uint8_t *a, const uint8_t *b, size_t n) {
    uint8_t r = 0;
    for (size_t i = 0; i < n; i++) r |= a[i] ^ b[i];
    return r == 0;
}

static void keygen(const uint8_t key[32], const uint8_t nonce[12], uint8_t otk[32]) {
    uint8_t z[32];
    memset(z, 0, sizeof(z));
    drmf_chacha20_xor(key, nonce, 0, z, otk, 32);  /* bloque 0 -> clave de un uso */
}

static void feed_mac(drmf_poly1305_ctx *st, const uint8_t *aad, size_t aad_len,
                     const uint8_t *ct, size_t ct_len) {
    static const uint8_t zeros[16] = {0};
    drmf_poly1305_update(st, aad, aad_len);
    if (aad_len % 16) drmf_poly1305_update(st, zeros, 16 - (aad_len % 16));
    drmf_poly1305_update(st, ct, ct_len);
    if (ct_len % 16) drmf_poly1305_update(st, zeros, 16 - (ct_len % 16));
    uint8_t lens[16];
    u64le(lens, aad_len);
    u64le(lens + 8, ct_len);
    drmf_poly1305_update(st, lens, 16);
}

void drmf_aead_encrypt(const uint8_t key[32], const uint8_t nonce[12],
                       const uint8_t *pt, size_t pt_len,
                       const uint8_t *aad, size_t aad_len,
                       uint8_t *out, uint8_t tag[16]) {
    uint8_t otk[32];
    keygen(key, nonce, otk);
    drmf_chacha20_xor(key, nonce, 1, pt, out, pt_len);
    drmf_poly1305_ctx st;
    drmf_poly1305_init(&st, otk);
    feed_mac(&st, aad, aad_len, out, pt_len);
    drmf_poly1305_finish(&st, tag);
    memset(otk, 0, sizeof(otk));
}

int drmf_aead_decrypt(const uint8_t key[32], const uint8_t nonce[12],
                      const uint8_t *ct, size_t ct_len,
                      const uint8_t *aad, size_t aad_len,
                      const uint8_t tag[16], uint8_t *out) {
    uint8_t otk[32];
    keygen(key, nonce, otk);
    drmf_poly1305_ctx st;
    drmf_poly1305_init(&st, otk);
    feed_mac(&st, aad, aad_len, ct, ct_len);
    uint8_t t[16];
    drmf_poly1305_finish(&st, t);
    memset(otk, 0, sizeof(otk));
    if (!ct_eq(t, tag, 16)) return -1;
    drmf_chacha20_xor(key, nonce, 1, ct, out, ct_len);
    return 0;
}
