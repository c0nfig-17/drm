"""Modo 'protect-data': protege un blob de datos (no ejecutable) como
contenedor cifrado .drmc + API de unwrap en C. NO ejecuta el blob.
"""
from __future__ import annotations

import os
import shutil
from typing import Any

from .. import crypto
from ..logging_util import BuildLogger

STUB_DIR = os.path.normpath(os.path.join(os.path.dirname(__file__), "..", "stub"))
DATA_AAD = b"DRMFDATA1"
UNWRAP_SOURCES = ["chacha20.c", "chacha20.h", "poly1305.c", "poly1305.h",
                  "aead.c", "aead.h", "drmf_reveal.c", "drmf_reveal.h"]

_EXAMPLE = """/* Ejemplo: revelar el asset en memoria. Compila con:
 *   gcc ejemplo_reveal.c chacha20.c poly1305.c aead.c drmf_reveal.c -o ejemplo
 * (o x86_64-w64-mingw32-gcc para Windows). La CLAVE la gestiona tu infra;
 * aquí va de ejemplo. Borra el buffer revelado tras usarlo. */
#include "drmf_reveal.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "uso: %s asset.drmc\\n", argv[0]); return 1; }
    FILE *f = fopen(argv[1], "rb"); fseek(f, 0, SEEK_END); long n = ftell(f);
    fseek(f, 0, SEEK_SET);
    unsigned char *c = malloc(n); if (fread(c, 1, n, f) != (size_t)n) return 1; fclose(f);
    unsigned char key[32] = {/* TODO: tu clave real */};
    unsigned char *out = NULL; size_t outlen = 0;
    int rc = drmf_reveal(c, n, key, &out, &outlen);
    if (rc != 0) { fprintf(stderr, "reveal fallo rc=%d\\n", rc); return 2; }
    fprintf(stderr, "asset revelado: %zu bytes\\n", outlen);
    /* ... usa 'out' ... */
    memset(out, 0, outlen); free(out); free(c);
    return 0;
}
"""


def pack_data(input_path: str, output_path: str, log: BuildLogger,
              key_out: str | None = None, emit_unwrap_dir: str | None = None
              ) -> dict[str, Any]:
    info: dict[str, Any] = {}
    with log.stage("protect-data", "leer asset") as st:
        with open(input_path, "rb") as fh:
            data = fh.read()
        st.ok(f"{len(data)} bytes")

    with log.stage("protect-data", "cifrar (ChaCha20-Poly1305)") as st:
        key = crypto.random_key()
        nonce = crypto.random_nonce()
        ct, tag = crypto.aead_encrypt(key, nonce, data, DATA_AAD)
        container = (b"DRMC" + bytes([1]) + b"\x00\x00\x00" + nonce + tag
                     + len(ct).to_bytes(8, "little") + ct)
        with open(output_path, "wb") as fh:
            fh.write(container)
        st.ok(f"contenedor .drmc: {len(container)} bytes")

    with log.stage("protect-data", "clave de descifrado") as st:
        key_hex = key.hex()
        if key_out:
            with open(key_out, "w", encoding="utf-8") as fh:
                fh.write(key_hex + "\n")
            st.ok(f"clave escrita en {key_out} (NO embebida; gestiónala en tu infra)")
        else:
            st.ok("clave generada (se muestra al final; NO embebida)")
        info["key_hex"] = key_hex

    if emit_unwrap_dir:
        with log.stage("protect-data", "emitir fuentes de unwrap") as st:
            os.makedirs(emit_unwrap_dir, exist_ok=True)
            for s in UNWRAP_SOURCES:
                shutil.copy2(os.path.join(STUB_DIR, s),
                             os.path.join(emit_unwrap_dir, s))
            with open(os.path.join(emit_unwrap_dir, "ejemplo_reveal.c"), "w",
                      encoding="utf-8") as fh:
                fh.write(_EXAMPLE)
            st.ok(f"fuentes C de unwrap en {emit_unwrap_dir}")
    info["container_size"] = len(container)
    return info
