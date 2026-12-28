/* Poly1305 (RFC 8439) — variante donna64 (dominio público, Andrew Moon).
 * Requiere soporte de __uint128 (gcc/clang en x86-64, también mingw x64). */
#include "poly1305.h"

static uint64_t U8TO64(const unsigned char *p) {
    return ((uint64_t)p[0]) | ((uint64_t)p[1] << 8) | ((uint64_t)p[2] << 16) |
           ((uint64_t)p[3] << 24) | ((uint64_t)p[4] << 32) | ((uint64_t)p[5] << 40) |
           ((uint64_t)p[6] << 48) | ((uint64_t)p[7] << 56);
}
static void U64TO8(unsigned char *p, uint64_t v) {
    for (int i = 0; i < 8; i++) { p[i] = (unsigned char)(v & 0xff); v >>= 8; }
}

void drmf_poly1305_init(drmf_poly1305_ctx *st, const unsigned char key[32]) {
    uint64_t t0 = U8TO64(&key[0]);
    uint64_t t1 = U8TO64(&key[8]);
    st->r[0] = (t0) & 0xffc0fffffff;
    st->r[1] = ((t0 >> 44) | (t1 << 20)) & 0xfffffc0ffff;
    st->r[2] = ((t1 >> 24)) & 0x00ffffffc0f;
    st->h[0] = st->h[1] = st->h[2] = 0;
    st->pad[0] = U8TO64(&key[16]);
    st->pad[1] = U8TO64(&key[24]);
    st->leftover = 0;
    st->final = 0;
}

static void poly1305_blocks(drmf_poly1305_ctx *st, const unsigned char *m, size_t bytes) {
    const uint64_t hibit = (st->final) ? 0 : ((uint64_t)1 << 40);
    uint64_t r0 = st->r[0], r1 = st->r[1], r2 = st->r[2];
    uint64_t h0 = st->h[0], h1 = st->h[1], h2 = st->h[2];
    uint64_t s1 = r1 * (5 << 2);
    uint64_t s2 = r2 * (5 << 2);
    while (bytes >= 16) {
        __uint128_t d0, d1, d2;
        uint64_t c;
        uint64_t t0 = U8TO64(&m[0]);
        uint64_t t1 = U8TO64(&m[8]);
        h0 += ((t0) & 0xfffffffffff);
        h1 += (((t0 >> 44) | (t1 << 20)) & 0xfffffffffff);
        h2 += ((((t1 >> 24)) & 0x3ffffffffff) | hibit);
        d0 = ((__uint128_t)h0 * r0); d0 += ((__uint128_t)h1 * s2); d0 += ((__uint128_t)h2 * s1);
        d1 = ((__uint128_t)h0 * r1); d1 += ((__uint128_t)h1 * r0); d1 += ((__uint128_t)h2 * s2);
        d2 = ((__uint128_t)h0 * r2); d2 += ((__uint128_t)h1 * r1); d2 += ((__uint128_t)h2 * r0);
        c = (uint64_t)(d0 >> 44); h0 = (uint64_t)d0 & 0xfffffffffff;
        d1 += c; c = (uint64_t)(d1 >> 44); h1 = (uint64_t)d1 & 0xfffffffffff;
        d2 += c; c = (uint64_t)(d2 >> 42); h2 = (uint64_t)d2 & 0x3ffffffffff;
        h0 += c * 5; c = h0 >> 44; h0 = h0 & 0xfffffffffff;
        h1 += c;
        m += 16; bytes -= 16;
    }
    st->h[0] = h0; st->h[1] = h1; st->h[2] = h2;
}

void drmf_poly1305_update(drmf_poly1305_ctx *st, const unsigned char *m, size_t bytes) {
    size_t i;
    if (st->leftover) {
        size_t want = 16 - st->leftover;
        if (want > bytes) want = bytes;
        for (i = 0; i < want; i++) st->buffer[st->leftover + i] = m[i];
        bytes -= want; m += want; st->leftover += want;
        if (st->leftover < 16) return;
        poly1305_blocks(st, st->buffer, 16);
        st->leftover = 0;
    }
    if (bytes >= 16) {
        size_t want = bytes & ~((size_t)15);
        poly1305_blocks(st, m, want);
        m += want; bytes -= want;
    }
    for (i = 0; i < bytes; i++) st->buffer[st->leftover + i] = m[i];
    st->leftover += bytes;
}

void drmf_poly1305_finish(drmf_poly1305_ctx *st, unsigned char mac[16]) {
    uint64_t h0, h1, h2, c, g0, g1, g2, t0, t1;
    if (st->leftover) {
        size_t i = st->leftover;
        st->buffer[i++] = 1;
        for (; i < 16; i++) st->buffer[i] = 0;
        st->final = 1;
        poly1305_blocks(st, st->buffer, 16);
    }
    h0 = st->h[0]; h1 = st->h[1]; h2 = st->h[2];
    c = h1 >> 44; h1 &= 0xfffffffffff;
    h2 += c; c = h2 >> 42; h2 &= 0x3ffffffffff;
    h0 += c * 5; c = h0 >> 44; h0 &= 0xfffffffffff;
    h1 += c; c = h1 >> 44; h1 &= 0xfffffffffff;
    h2 += c; c = h2 >> 42; h2 &= 0x3ffffffffff;
    h0 += c * 5; c = h0 >> 44; h0 &= 0xfffffffffff;
    h1 += c;
    g0 = h0 + 5; c = g0 >> 44; g0 &= 0xfffffffffff;
    g1 = h1 + c; c = g1 >> 44; g1 &= 0xfffffffffff;
    g2 = h2 + c - ((uint64_t)1 << 42);
    c = (g2 >> 63) - 1;
    g0 &= c; g1 &= c; g2 &= c;
    c = ~c;
    h0 = (h0 & c) | g0; h1 = (h1 & c) | g1; h2 = (h2 & c) | g2;
    t0 = st->pad[0]; t1 = st->pad[1];
    h0 += ((t0) & 0xfffffffffff);                   c = h0 >> 44; h0 &= 0xfffffffffff;
    h1 += (((t0 >> 44) | (t1 << 20)) & 0xfffffffffff) + c; c = h1 >> 44; h1 &= 0xfffffffffff;
    h2 += (((t1 >> 24)) & 0x3ffffffffff) + c;        h2 &= 0x3ffffffffff;
    h0 = ((h0) | (h1 << 44));
    h1 = ((h1 >> 20) | (h2 << 24));
    U64TO8(&mac[0], h0);
    U64TO8(&mac[8], h1);
}

void drmf_poly1305(const unsigned char *m, size_t bytes,
                   const unsigned char key[32], unsigned char mac[16]) {
    drmf_poly1305_ctx st;
    drmf_poly1305_init(&st, key);
    drmf_poly1305_update(&st, m, bytes);
    drmf_poly1305_finish(&st, mac);
}
