/* Ofuscación: hash ror13 (para resolver APIs/módulos sin dejar nombres en
 * claro) y des-XOR de literales. El hash DEBE coincidir con pack_win.py. */
#ifndef DRMF_WIN_OBF_H
#define DRMF_WIN_OBF_H
#include <stdint.h>
#include <stddef.h>

/* Hash ror13-add sobre bytes. */
uint32_t drmf_hash_bytes(const void *data, size_t n);

/* Hash de un nombre de export ASCII (sensible a mayúsculas, sin terminador). */
uint32_t drmf_hash_ascii(const char *s);

/* Hash de un nombre de módulo: ASCII en MAYÚSCULAS (insensible a caso). */
uint32_t drmf_hash_ascii_upper(const char *s);

/* Des-XOR de un literal ofuscado -> buffer destino (añade terminador). */
void drmf_deob(char *dst, const unsigned char *src, size_t n, uint8_t key);

#endif
