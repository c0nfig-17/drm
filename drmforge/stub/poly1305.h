/* Poly1305 (RFC 8439). Implementación donna64 (dominio público, A. Moon). */
#ifndef DRMF_POLY1305_H
#define DRMF_POLY1305_H
#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint64_t r[3];
    uint64_t h[3];
    uint64_t pad[2];
    size_t leftover;
    unsigned char buffer[16];
    unsigned char final;
} drmf_poly1305_ctx;

void drmf_poly1305_init(drmf_poly1305_ctx *st, const unsigned char key[32]);
void drmf_poly1305_update(drmf_poly1305_ctx *st, const unsigned char *m, size_t bytes);
void drmf_poly1305_finish(drmf_poly1305_ctx *st, unsigned char mac[16]);
void drmf_poly1305(const unsigned char *m, size_t bytes,
                   const unsigned char key[32], unsigned char mac[16]);

#endif
