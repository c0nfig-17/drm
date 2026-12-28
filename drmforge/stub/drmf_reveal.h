/* Desprotección de un ASSET DE DATOS (no ejecutable) en memoria.
 *
 * Para blobs .bin que NO son PE: en vez de ejecutarlos (eso sería un runner de
 * shellcode), se protegen como datos cifrados y el programa del compañero los
 * revela en memoria con esta API, pasando la clave que gestione su infra.
 * Multiplataforma (solo cripto portable).
 */
#ifndef DRMF_REVEAL_H
#define DRMF_REVEAL_H
#include <stddef.h>
#include <stdint.h>

/* Formato del contenedor .drmc:
 *   "DRMC"(4) ver(1) rsv(3) nonce(12) tag(16) ct_len(8 LE) ciphertext
 * AAD = "DRMFDATA1". Cabecera = 44 bytes. */
#define DRMF_REVEAL_HDR 44

/* Verifica y descifra el contenedor con 'key' (32 bytes). En éxito reserva
 * *out (malloc) con *outlen bytes y devuelve 0. Errores: -1 formato, -2 MAC
 * inválido (clave errónea o manipulación), -3 sin memoria. El llamante libera
 * *out con free() (idealmente tras borrarlo de memoria). */
int drmf_reveal(const unsigned char *container, size_t clen,
                const unsigned char key[32],
                unsigned char **out, size_t *outlen);

#endif
