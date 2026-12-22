#!/usr/bin/env python3
"""Search patterns for AES-256-GCM, computed outside the measured process.

Writes every form of the (artificial) secret as inverted hex, 8 bytes per pattern, so that half a copy is found too.
Independent of the measured crates: own AES key schedule and POLYVAL arithmetic, checked against `cryptography` and
the RFC 8452 vectors. Usage: needles.py <output directory>
"""

import pathlib
import sys

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

NONCE = bytes([7] * 12)
LEN = 4096


def pattern(base, step, n):
    return bytes(base ^ (i * step & 255) for i in range(n))


KEY = pattern(0xC3, 11, 32)
PLAIN = pattern(0x2E, 9, LEN)


def xtime(a):
    return ((a << 1) ^ (0x11B if a & 0x80 else 0)) & 0xFF


def gmul(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        a, b = xtime(a), b >> 1
    return r


def sbox():
    box = []
    for x in range(256):
        inv = next((y for y in range(256) if gmul(x, y) == 1), 0)
        r = 0x63
        for s in range(5):
            r ^= (inv << s | inv >> (8 - s)) & 0xFF
        box.append(r)
    return box


def round_keys(key):
    box, w, rcon = sbox(), [key[i : i + 4] for i in range(0, 32, 4)], 1
    for i in range(8, 60):
        t = w[-1]
        if i % 8 == 0:
            t = bytes(box[b] for b in t[1:] + t[:1])
            t = bytes([t[0] ^ rcon]) + t[1:]
            rcon = xtime(rcon)
        elif i % 8 == 4:
            t = bytes(box[b] for b in t)
        w.append(bytes(a ^ b for a, b in zip(w[i - 8], t)))
    return [b"".join(w[i : i + 4]) for i in range(0, 60, 4)]


def inv_mix(rk):
    m = [14, 11, 13, 9]
    return bytes(
        gmul(rk[c + 0], m[(0 - r) % 4]) ^ gmul(rk[c + 1], m[(1 - r) % 4])
        ^ gmul(rk[c + 2], m[(2 - r) % 4]) ^ gmul(rk[c + 3], m[(3 - r) % 4])
        for c in range(0, 16, 4)
        for r in range(4)
    )


POLY = 1 << 128 | 1 << 127 | 1 << 126 | 1 << 121 | 1


def reduce(v):
    for bit in range(v.bit_length() - 1, 127, -1):
        if v >> bit & 1:
            v ^= POLY << (bit - 128)
    return v


def clmul(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        a, b = a << 1, b >> 1
    return r


X_INV_128 = 1 << 127 | 1 << 124 | 1 << 121 | 1 << 114 | 1


def dot(a, b):
    """POLYVAL product a*b*x^-128."""
    return reduce(clmul(reduce(clmul(a, b)), X_INV_128))


def le(v):
    return v.to_bytes(16, "little")


def d_term(h):
    lo, hi = h & (1 << 64) - 1, h >> 64
    return (lo << 64 | hi) ^ clmul(lo, 0xC200000000000000)


def rev64(b):
    return int(f"{int.from_bytes(b, 'little'):064b}"[::-1], 2).to_bytes(8, "little")


def self_check():
    num = lambda s: int.from_bytes(bytes.fromhex(s), "little")
    h = num("25629347589242761d31f826ba4b757b")
    s = dot(num("4f4f95668c83dfb6401762bb2d01a262"), h)
    s = dot(s ^ num("d1a24ddd2721d006bbe45f20d3c9f362"), h)
    assert le(s) == bytes.fromhex("f7a3b47b846119fae5b7866cf5e5b77e")
    assert le(reduce(num("9c98c04df9387ded828175a92ba652d8") << 1)) == bytes.fromhex("3931819bf271fada0503eb52574ca572")
    # FIPS 197 A.3, last round key.
    key = bytes.fromhex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4")
    assert round_keys(key)[14] == bytes.fromhex("fe4890d1e6188d0b046df344706c631e")
    # FIPS 197 B / 5.3.3 example column for InvMixColumns.
    assert inv_mix(bytes.fromhex("8e4da1bc" * 4)) == bytes.fromhex("db135345" * 4)


def ecb(block):
    e = Cipher(algorithms.AES(KEY), modes.ECB()).encryptor()
    return e.update(block)


def forms():
    rks = round_keys(KEY)
    assert rks[0] + rks[1] == KEY
    yield "key-0", KEY[:16]
    yield "key-1", KEY[16:]
    for i, rk in enumerate(rks[2:], 2):
        yield f"enc-rk{i}", rk
    for i, rk in enumerate(rks[1:14], 1):
        yield f"dec-rk{i}", inv_mix(rk)
    h = ecb(bytes(16))
    yield "ghash-h", h
    yield "ghash-h-reversed", h[::-1]
    h1 = reduce(int.from_bytes(h[::-1], "little") << 1)
    h2 = dot(h1, h1)
    for i, power in enumerate([h1, h2, dot(h2, h1), dot(h2, h2)], 1):
        yield f"polyval-h{i}", le(power)
        yield f"polyval-d{i}", le(d_term(power))
    yield "polyval-h1-bitrev", rev64(le(h1)[:8]) + rev64(le(h1)[8:])
    yield "tag-mask", ecb(NONCE + (1).to_bytes(4, "big"))
    yield "keystream-first", ecb(NONCE + (2).to_bytes(4, "big"))
    yield "keystream-last", ecb(NONCE + (1 + LEN // 16).to_bytes(4, "big"))
    yield "plain-0", PLAIN[:16]
    yield "plain-128", PLAIN[128:144]
    yield "plain-240", PLAIN[240:256]


def main():
    self_check()
    out = pathlib.Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)
    lines, seen = [], set()
    for name, value in forms():
        assert len(value) == 16, name
        for half in (0, 1):
            part = value[8 * half : 8 * half + 8]
            assert part not in seen, name
            seen.add(part)
            lines.append(f"{name}/{half}\t{bytes(b ^ 255 for b in part).hex()}\n")
    (out / "aes-gcm.needles").write_text("".join(lines))
    (out / "aes-gcm.sealed").write_bytes(AESGCM(KEY).encrypt(NONCE, PLAIN, b"aad"))


if __name__ == "__main__":
    main()
