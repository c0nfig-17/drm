/* ChaCha20 (RFC 8439) — debe coincidir bit a bit con drmforge/crypto.py */
#ifndef DRMF_CHACHA20_H
#define DRMF_CHACHA20_H
#include <stdint.h>
#include <stddef.h>

/* XOR del keystream ChaCha20 sobre `in` -> `out` (len bytes).
 * key: 32 bytes, nonce: 12 bytes, counter inicial de 32 bits (normalmente 0).
 * Cifrar y descifrar son la misma operación. */
void drmf_chacha20_xor(const uint8_t key[32], const uint8_t nonce[12],
                       uint32_t counter, const uint8_t *in, uint8_t *out,
                       size_t len);

#endif
