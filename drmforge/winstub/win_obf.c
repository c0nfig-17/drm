#include "win_obf.h"

static inline uint32_t ror32(uint32_t v, int c) {
    return (v >> c) | (v << (32 - c));
}

uint32_t drmf_hash_bytes(const void *data, size_t n) {
    const uint8_t *p = (const uint8_t *)data;
    uint32_t h = 0;
    for (size_t i = 0; i < n; i++) {
        h = ror32(h, 13);
        h += p[i];
    }
    return h;
}

uint32_t drmf_hash_ascii(const char *s) {
    uint32_t h = 0;
    for (; *s; s++) {
        h = ror32(h, 13);
        h += (uint8_t)(*s);
    }
    return h;
}

uint32_t drmf_hash_ascii_upper(const char *s) {
    uint32_t h = 0;
    for (; *s; s++) {
        char c = *s;
        if (c >= 'a' && c <= 'z') c -= 32;
        h = ror32(h, 13);
        h += (uint8_t)c;
    }
    return h;
}

void drmf_deob(char *dst, const unsigned char *src, size_t n, uint8_t key) {
    for (size_t i = 0; i < n; i++) dst[i] = (char)(src[i] ^ key);
    dst[n] = '\0';
}
