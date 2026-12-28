/* SHA-256 compacto (dominio público, estilo Brad Conte). */
#ifndef DRMF_SHA256_H
#define DRMF_SHA256_H
#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint8_t data[64];
    uint32_t datalen;
    uint64_t bitlen;
    uint32_t state[8];
} drmf_sha256_ctx;

void drmf_sha256_init(drmf_sha256_ctx *ctx);
void drmf_sha256_update(drmf_sha256_ctx *ctx, const uint8_t *data, size_t len);
void drmf_sha256_final(drmf_sha256_ctx *ctx, uint8_t hash[32]);
void drmf_sha256(const void *data, size_t len, uint8_t out[32]);

#endif
