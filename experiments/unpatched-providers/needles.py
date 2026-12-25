#!/usr/bin/env python3
"""Search patterns, computed outside the measured process.

Writes the forms of the (artificial) secrets as inverted hex, usually 8 bytes per pattern, so that parts are found too.
Independent of the measured crates and checked against published vectors; the probe in turn compares its results with
the values computed here. Usage: needles.py <algorithm> <output directory> <probe>
The files for age and OpenPGP come from the probe itself (`emit`) and are decrypted and verified here.
"""

import base64
import hmac
import pathlib
import subprocess
import sys
import tempfile

import argon_forms
import hybrid_forms
import kem_forms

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


def invert(data):
    return bytes(b ^ 255 for b in data)


def aes_gcm():
    self_check()
    parts = [(f"{name}/{h}", value[8 * h : 8 * h + 8]) for name, value in forms() for h in (0, 1)]
    return parts, AESGCM(KEY).encrypt(NONCE, PLAIN, b"aad")


def ml_kem():
    parts, c, shared, rejected = kem_forms.forms(
        pattern(0x51, 13, 32), pattern(0xA7, 7, 32), pattern(0x39, 23, 32)
    )
    return parts, c + invert(shared) + invert(rejected)


def argon2id(lanes, memory_kib=1024, passes=3):
    parts, tag = argon_forms.forms(pattern(0x6B, 29, 32), pattern(0x10, 3, 16), passes, memory_kib, lanes)
    return parts, invert(tag)


def hkdf_hmac():
    """HKDF-SHA256 (RFC 5869), then a MAC with the derived key, as in an age header."""
    hybrid_forms.self_check()
    ikm = pattern(0x4D, 19, 32)
    prk = hybrid_forms.extract(b"public salt", ikm)
    okm = hybrid_forms.expand(prk, b"public info", 32)
    parts = [p for n, v in (("ikm", ikm), ("prk", prk), ("okm", okm)) for p in hybrid_forms.windows(n, v)]
    parts += hybrid_forms.hmac_states("prk", prk) + hybrid_forms.hmac_states("okm", okm)
    return parts, invert(okm) + hmac.digest(okm, b"public message", "sha256")


def x25519():
    secret, peer = pattern(0x95, 21, 32), hybrid_forms.x_public(pattern(0x33, 5, 32))
    shared = hybrid_forms.x_shared(secret, peer)
    return hybrid_forms.scalar("x25519", secret) + hybrid_forms.windows("shared", shared), peer + invert(shared)


def ed25519():
    import pgp_forms  # uses this module

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    seed, message = pattern(0x63, 15, 32), b"public message"
    signature = Ed25519PrivateKey.from_private_bytes(seed).sign(message)
    return hybrid_forms.unique(pgp_forms.ed25519_forms(seed, message)), signature


def ml_dsa():
    import mldsa_forms

    signature = emit("ml-dsa-65")("signature", b"")
    return hybrid_forms.unique(mldsa_forms.forms(pattern(0x1D, 27, 32), b"public message", signature)[0]), signature


def base64_json():
    """A secret that goes through Base64 and JSON. PQKeep passes only public or encrypted data to both."""
    secret = pattern(0x71, 37, 32)
    text = base64.b64encode(b"p" * 480 + secret + b"p" * 480)
    # 480 is a multiple of 3: from there on the text depends on the secret only, up to its last two bytes.
    parts = hybrid_forms.windows("secret", secret) + hybrid_forms.windows("base64", text[640:680])
    return parts, invert(b'{\n  "secret": "' + text + b'"\n}')


def emit(algorithm):
    """Output of `probe emit`, for the external parts known so far."""

    def run(what, external):
        with tempfile.NamedTemporaryFile() as file:
            file.write(external)
            file.flush()
            return subprocess.run(
                [sys.argv[3], "emit", algorithm, what, file.name], stdout=subprocess.PIPE, check=True
            ).stdout

    return run


FILE_LEN = 131073


def age_pq():
    import age_forms

    hybrid_forms.self_check()
    return age_forms.forms(pattern(0x1D, 27, 32), pattern(0x2E, 9, FILE_LEN), emit("age-pq"))


def openpgp():
    import pgp_forms  # uses this module

    self_check()
    hybrid_forms.self_check()
    seeds = [pattern(*p, 32) for p in ((0x63, 15), (0x1D, 27), (0x95, 21), (0x51, 13), (0xA7, 7))]
    return pgp_forms.forms(*seeds, pattern(0x2E, 9, FILE_LEN), emit("openpgp-pqc"))


ALGORITHMS = {
    "aes-gcm": aes_gcm,
    "ml-kem-768": ml_kem,
    "argon2id-p1": lambda: argon2id(1),
    "argon2id-p4": lambda: argon2id(4),
    "argon2id-256m": lambda: argon2id(1, 1 << 18),
    "argon2id-1g": lambda: argon2id(1, 1 << 20, 4),
    "hkdf-hmac": hkdf_hmac,
    "x25519": x25519,
    "ed25519": ed25519,
    "ml-dsa-65": ml_dsa,
    "base64-json": base64_json,
    "age-pq": age_pq,
    "openpgp-pqc": openpgp,
}


def main():
    parts, external = ALGORITHMS[sys.argv[1]]()
    values = [value for _, value in parts]
    assert len(set(values)) == len(values) and all(len(v) >= 8 for v in values)
    out = pathlib.Path(sys.argv[2])
    out.mkdir(parents=True, exist_ok=True)
    (out / "needles").write_text("".join(f"{name}\t{invert(value).hex()}\n" for name, value in parts))
    (out / "external").write_bytes(external)


if __name__ == "__main__":
    main()
