"""What age and OpenPGP have in common: the test random source, X25519, HKDF-SHA256 with its secret inner states."""

import hashlib
import hmac

import kem_forms

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

M64 = (1 << 64) - 1


def draw(length, n):
    """The n-th draw of this length, as in src/random.rs (stream 0)."""
    out = b""
    for i in range((length + 7) // 8):
        x = length << 48 | n << 16 | (i + 1)
        x = (x ^ x >> 30) * 0xBF58476D1CE4E5B9 & M64
        x = (x ^ x >> 27) * 0x94D049BB133111EB & M64
        out += (x ^ x >> 31).to_bytes(8, "little")
    return out[:length]


def x_public(secret):
    return X25519PrivateKey.from_private_bytes(secret).public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def x_shared(secret, public):
    return X25519PrivateKey.from_private_bytes(secret).exchange(X25519PublicKey.from_public_bytes(public))


def clamp(secret):
    return bytes([secret[0] & 248]) + secret[1:31] + bytes([secret[31] & 127 | 64])


def windows(name, data, offsets=None, size=8):
    offsets = range(0, len(data) - size + 1, size) if offsets is None else offsets
    return [(f"{name}@{o}", data[o : o + size]) for o in offsets]


def scalar(name, secret):
    return windows(name, secret) + windows(name + "-clamped", clamp(secret), (0, 24))


def kem(d, z, ciphertext):
    """ML-KEM patterns and shared key; the message comes from an independent decapsulation."""
    message, _, _ = kem_forms.decrypt(kem_forms.keygen(d), ciphertext)
    parts, again, shared, _ = kem_forms.forms(d, z, message)
    assert again == ciphertext
    return [p for p in parts if not p[0].startswith("kbar-bad")], shared


def primes():
    found = []
    n = 2
    while len(found) < 64:
        if all(n % p for p in found):
            found.append(n)
        n += 1
    return found


def root(n, k):
    """floor(n^(1/k) * 2^32) mod 2^32"""
    n <<= 32 * k
    lo, hi = 0, 1 << 48
    while hi - lo > 1:
        mid = (lo + hi) // 2
        lo, hi = (mid, hi) if mid**k <= n else (lo, mid)
    return lo & 0xFFFFFFFF


K = [root(p, 3) for p in primes()]
H0 = [root(p, 2) for p in primes()[:8]]


def compress(state, block):
    rot = lambda x, n: (x >> n | x << (32 - n)) & 0xFFFFFFFF
    w = [int.from_bytes(block[i : i + 4], "big") for i in range(0, 64, 4)]
    for i in range(16, 64):
        s0 = rot(w[i - 15], 7) ^ rot(w[i - 15], 18) ^ w[i - 15] >> 3
        s1 = rot(w[i - 2], 17) ^ rot(w[i - 2], 19) ^ w[i - 2] >> 10
        w.append((w[i - 16] + s0 + w[i - 7] + s1) & 0xFFFFFFFF)
    a, b, c, d, e, f, g, h = state
    for i in range(64):
        t1 = h + (rot(e, 6) ^ rot(e, 11) ^ rot(e, 25)) + (e & f ^ ~e & g) + K[i] + w[i]
        t2 = (rot(a, 2) ^ rot(a, 13) ^ rot(a, 22)) + (a & b ^ a & c ^ b & c)
        a, b, c, d, e, f, g, h = (t1 + t2) & 0xFFFFFFFF, a, b, c, (d + t1) & 0xFFFFFFFF, e, f, g
    return [(x + y) & 0xFFFFFFFF for x, y in zip(state, (a, b, c, d, e, f, g, h))]


def hmac_states(name, key):
    """The states after the key block: worth as much as the key itself."""
    assert len(key) <= 64
    out = []
    for half, pad in ("inner", 0x36), ("outer", 0x5C):
        state = compress(H0, bytes(b ^ pad for b in key.ljust(64, b"\0")))
        out += windows(f"{name}-hmac-{half}", b"".join(x.to_bytes(4, "little") for x in state))
    return out


def extract(salt, ikm):
    return hmac.digest(salt or bytes(32), ikm, "sha256")


def expand(prk, info, length):
    out = block = b""
    while len(out) < length:
        block = hmac.digest(prk, block + info + bytes([len(out) // 32 + 1]), "sha256")
        out += block
    return out[:length]


def self_check():
    abc = compress(H0, b"abc\x80" + bytes(59) + b"\x18")
    assert b"".join(x.to_bytes(4, "big") for x in abc) == hashlib.sha256(b"abc").digest()
    # RFC 5869, test case 1.
    prk = extract(bytes(range(13)), b"\x0b" * 22)
    assert expand(prk, bytes(range(0xF0, 0xFA)), 42).hex().startswith("3cb25f25faacd57a90434f64d0362f2a")


def pack(parts):
    """Input files for the probe: u32 little endian length, then the bytes."""
    return b"".join(len(p).to_bytes(4, "little") + p for p in parts)


def unique(parts):
    seen, out = set(), []
    for name, value in parts:
        if value not in seen:
            seen.add(value)
            out.append((name, value))
    return out
