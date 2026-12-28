#include "drmf_reveal.h"
#include "aead.h"
#include <stdlib.h>
#include <string.h>

static uint64_t le64(const unsigned char *p) {
    uint64_t v = 0;
    for (int i = 7; i >= 0; i--) v = (v << 8) | p[i];
    return v;
}

int drmf_reveal(const unsigned char *c, size_t clen,
                const unsigned char key[32],
                unsigned char **out, size_t *outlen) {
    if (clen < DRMF_REVEAL_HDR) return -1;
    if (memcmp(c, "DRMC", 4) != 0) return -1;
    const unsigned char *nonce = c + 8;
    const unsigned char *tag = c + 20;
    uint64_t ctlen = le64(c + 36);
    if ((uint64_t)DRMF_REVEAL_HDR + ctlen > clen) return -1;
    const unsigned char *ct = c + DRMF_REVEAL_HDR;
    unsigned char *buf = (unsigned char *)malloc(ctlen ? ctlen : 1);
    if (!buf) return -3;
    if (drmf_aead_decrypt(key, nonce, ct, (size_t)ctlen,
                          (const unsigned char *)"DRMFDATA1", 9, tag, buf) != 0) {
        free(buf);
        return -2;
    }
    *out = buf;
    *outlen = (size_t)ctlen;
    return 0;
}
