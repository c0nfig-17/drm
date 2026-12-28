"""ChaCha20 (RFC 8439) en Python puro.

Esta implementación DEBE producir exactamente el mismo keystream que la
versión en C (`drmforge/stub/chacha20.c`), porque empaquetamos aquí y
desciframos allí. El test `tests/test_crypto_interop.py` verifica el
round-trip Python->C en cada build.

Convención: clave de 32 bytes, nonce de 12 bytes, contador de 32 bits que
empieza en 0 e incrementa por bloque de 64 bytes.

No es criptografía "secreta": en un DRM offline la clave acaba embebida en
el binario y es recuperable. ChaCha20 aquí sirve para que el payload no sea
legible *en reposo* (mata strings/símbolos en el fichero), no como secreto
inquebrantable. Ver docs/modelo-amenazas.md.
"""
from __future__ import annotations

import hashlib
import os
import struct

_CONST = (0x61707865, 0x3320646E, 0x79622D32, 0x6B206574)
_MASK = 0xFFFFFFFF


def _rotl32(v: int, c: int) -> int:
    v &= _MASK
    return ((v << c) & _MASK) | (v >> (32 - c))


def _quarter(s: list[int], a: int, b: int, c: int, d: int) -> None:
    s[a] = (s[a] + s[b]) & _MASK; s[d] ^= s[a]; s[d] = _rotl32(s[d], 16)
    s[c] = (s[c] + s[d]) & _MASK; s[b] ^= s[c]; s[b] = _rotl32(s[b], 12)
    s[a] = (s[a] + s[b]) & _MASK; s[d] ^= s[a]; s[d] = _rotl32(s[d], 8)
    s[c] = (s[c] + s[d]) & _MASK; s[b] ^= s[c]; s[b] = _rotl32(s[b], 7)


def _block(key_words, counter: int, nonce_words) -> bytes:
    s = [
        _CONST[0], _CONST[1], _CONST[2], _CONST[3],
        key_words[0], key_words[1], key_words[2], key_words[3],
        key_words[4], key_words[5], key_words[6], key_words[7],
        counter & _MASK, nonce_words[0], nonce_words[1], nonce_words[2],
    ]
    w = list(s)
    for _ in range(10):
        _quarter(w, 0, 4, 8, 12)
        _quarter(w, 1, 5, 9, 13)
        _quarter(w, 2, 6, 10, 14)
        _quarter(w, 3, 7, 11, 15)
        _quarter(w, 0, 5, 10, 15)
        _quarter(w, 1, 6, 11, 12)
        _quarter(w, 2, 7, 8, 13)
        _quarter(w, 3, 4, 9, 14)
    out = bytearray()
    for i in range(16):
        out += struct.pack("<I", (w[i] + s[i]) & _MASK)
    return bytes(out)


def chacha20_xor(key: bytes, nonce: bytes, data: bytes, counter: int = 0) -> bytes:
    """Cifra/descifra `data` con ChaCha20. Simétrico (XOR con keystream)."""
    if len(key) != 32:
        raise ValueError("la clave ChaCha20 debe ser de 32 bytes")
    if len(nonce) != 12:
        raise ValueError("el nonce ChaCha20 debe ser de 12 bytes")
    key_words = struct.unpack("<8I", key)
    nonce_words = struct.unpack("<3I", nonce)
    out = bytearray(len(data))
    for i in range(0, len(data), 64):
        ks = _block(key_words, counter + i // 64, nonce_words)
        chunk = data[i:i + 64]
        for j in range(len(chunk)):
            out[i + j] = chunk[j] ^ ks[j]
    return bytes(out)


def _clamp_r(r: int) -> int:
    return r & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF


def _poly1305_mac(msg: bytes, key: bytes) -> bytes:
    """Poly1305 (RFC 8439). key = 32 bytes (r||s)."""
    r = _clamp_r(int.from_bytes(key[:16], "little"))
    s = int.from_bytes(key[16:32], "little")
    p = (1 << 130) - 5
    acc = 0
    for i in range(0, len(msg), 16):
        block = msg[i:i + 16]
        n = int.from_bytes(block + b"\x01", "little")
        acc = ((acc + n) * r) % p
    acc = (acc + s) % (1 << 128)
    return acc.to_bytes(16, "little")


def _pad16(x: bytes) -> bytes:
    rem = len(x) % 16
    return b"\x00" * (16 - rem) if rem else b""


def _poly1305_key_gen(key: bytes, nonce: bytes) -> bytes:
    # bloque 0 de ChaCha20 sobre 32 ceros -> clave de un solo uso
    return chacha20_xor(key, nonce, b"\x00" * 32, counter=0)


def aead_encrypt(key: bytes, nonce: bytes, plaintext: bytes,
                 aad: bytes = b"") -> tuple[bytes, bytes]:
    """ChaCha20-Poly1305 AEAD (RFC 8439). Devuelve (ciphertext, tag16)."""
    otk = _poly1305_key_gen(key, nonce)
    ct = chacha20_xor(key, nonce, plaintext, counter=1)
    mac_data = (aad + _pad16(aad) + ct + _pad16(ct)
                + len(aad).to_bytes(8, "little") + len(ct).to_bytes(8, "little"))
    tag = _poly1305_mac(mac_data, otk)
    return ct, tag


def aead_decrypt(key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes,
                 aad: bytes = b"") -> bytes | None:
    """Verifica el tag y descifra. Devuelve el plaintext o None si falla el MAC."""
    otk = _poly1305_key_gen(key, nonce)
    mac_data = (aad + _pad16(aad) + ciphertext + _pad16(ciphertext)
                + len(aad).to_bytes(8, "little") + len(ciphertext).to_bytes(8, "little"))
    expected = _poly1305_mac(mac_data, otk)
    import hmac as _hmac
    if not _hmac.compare_digest(expected, tag):
        return None
    return chacha20_xor(key, nonce, ciphertext, counter=1)


def random_key() -> bytes:
    return os.urandom(32)


def random_nonce() -> bytes:
    return os.urandom(12)


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()
