/* ChaCha20 (RFC 8439). Implementación compacta, sin dependencias.
 * Reflejo exacto de drmforge/crypto.py (verificado por test de interop). */
#include "chacha20.h"
#include <string.h>

static inline uint32_t rotl32(uint32_t v, int c) {
    return (v << c) | (v >> (32 - c));
}

#define QR(a, b, c, d)        \
    a += b; d ^= a; d = rotl32(d, 16); \
    c += d; b ^= c; b = rotl32(b, 12); \
    a += b; d ^= a; d = rotl32(d, 8);  \
    c += d; b ^= c; b = rotl32(b, 7);

static void chacha20_block(const uint32_t in[16], uint8_t out[64]) {
    uint32_t x[16];
    memcpy(x, in, sizeof(x));
    for (int i = 0; i < 10; i++) {
        QR(x[0], x[4], x[8],  x[12]); QR(x[1], x[5], x[9],  x[13]);
        QR(x[2], x[6], x[10], x[14]); QR(x[3], x[7], x[11], x[15]);
        QR(x[0], x[5], x[10], x[15]); QR(x[1], x[6], x[11], x[12]);
        QR(x[2], x[7], x[8],  x[13]); QR(x[3], x[4], x[9],  x[14]);
    }
    for (int i = 0; i < 16; i++) {
        uint32_t v = x[i] + in[i];
        out[4 * i + 0] = (uint8_t)(v & 0xff);
        out[4 * i + 1] = (uint8_t)((v >> 8) & 0xff);
        out[4 * i + 2] = (uint8_t)((v >> 16) & 0xff);
        out[4 * i + 3] = (uint8_t)((v >> 24) & 0xff);
    }
}

static uint32_t rd32le(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

void drmf_chacha20_xor(const uint8_t key[32], const uint8_t nonce[12],
                       uint32_t counter, const uint8_t *in, uint8_t *out,
                       size_t len) {
    uint32_t state[16];
    state[0] = 0x61707865u; state[1] = 0x3320646eu;
    state[2] = 0x79622d32u; state[3] = 0x6b206574u;
    for (int i = 0; i < 8; i++) state[4 + i] = rd32le(key + 4 * i);
    state[12] = counter;
    for (int i = 0; i < 3; i++) state[13 + i] = rd32le(nonce + 4 * i);

    uint8_t ks[64];
    size_t off = 0;
    while (off < len) {
        chacha20_block(state, ks);
        size_t n = len - off;
        if (n > 64) n = 64;
        for (size_t j = 0; j < n; j++) out[off + j] = in[off + j] ^ ks[j];
        off += n;
        state[12]++; /* siguiente bloque */
    }
}
