/* ChaCha20-Poly1305 AEAD (RFC 8439). Debe coincidir con crypto.py. */
#ifndef DRMF_AEAD_H
#define DRMF_AEAD_H
#include <stddef.h>
#include <stdint.h>

/* Cifra plaintext -> out (ct_len bytes) y produce tag[16]. */
void drmf_aead_encrypt(const uint8_t key[32], const uint8_t nonce[12],
                       const uint8_t *pt, size_t pt_len,
                       const uint8_t *aad, size_t aad_len,
                       uint8_t *out, uint8_t tag[16]);

/* Verifica el tag y descifra ct -> out (ct_len bytes). Devuelve 0 si ok, -1 si
 * el MAC no valida (clave errónea o manipulación). */
int drmf_aead_decrypt(const uint8_t key[32], const uint8_t nonce[12],
                      const uint8_t *ct, size_t ct_len,
                      const uint8_t *aad, size_t aad_len,
                      const uint8_t tag[16], uint8_t *out);

#endif
