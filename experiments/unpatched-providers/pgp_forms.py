"""RFC 9980 message and signature (v6 key, ML-KEM-768+X25519, ML-DSA-65+Ed25519), read independently of rPGP."""

import hashlib

import kem_forms
import mldsa_forms
from hybrid_forms import draw, expand, extract, hmac_states, kem, pack, scalar, unique, windows, x_public, x_shared
from needles import inv_mix, round_keys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESOCB3
from cryptography.hazmat.primitives.keywrap import aes_key_unwrap
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

ORDER = 2**252 + 27742317777372353535851937790883648493


def packets(data):
    """New-format packets, partial lengths joined."""
    at, out = 0, []
    while at < len(data):
        assert data[at] & 0xC0 == 0xC0
        tag, body, more, at = data[at] & 63, b"", True, at + 1
        while more:
            first, at, more = data[at], at + 1, False
            if first < 192:
                size = first
            elif first < 224:
                size, at = (first - 192 << 8) + data[at] + 192, at + 1
            elif first < 255:
                size, more = 1 << (first & 31), True
            else:
                size, at = int.from_bytes(data[at : at + 4], "big"), at + 4
            body, at = body + data[at : at + size], at + size
        out.append((tag, body))
    return out


def aes_forms(name, key):
    rks = round_keys(key)
    out = windows(name, key)
    for i, rk in enumerate(rks[2:], 2):
        out += windows(f"{name}-enc-rk{i}", rk)
    for i, rk in enumerate(rks[1:14], 1):
        out += windows(f"{name}-dec-rk{i}", inv_mix(rk))
    return out


def ocb_forms(key):
    def double(b):
        v = int.from_bytes(b, "big") << 1
        return (v & (1 << 128) - 1 ^ (0x87 if v >> 128 else 0)).to_bytes(16, "big")

    star = Cipher(algorithms.AES(key), modes.ECB()).encryptor().update(bytes(16))
    dollar = double(star)
    l0 = double(dollar)
    return [p for n, v in (("star", star), ("dollar", dollar), ("0", l0), ("1", double(l0))) for p in windows(f"ocb-l-{n}", v)]


def message(file, x, d, z, plain):
    (pkesk_tag, pkesk), (seipd_tag, seipd) = packets(file)
    assert (pkesk_tag, seipd_tag) == (1, 18) and pkesk[0] == 6 and pkesk[2 + pkesk[1]] == 35
    fields = pkesk[3 + pkesk[1] :]
    ct_x, ct_m, wrapped = fields[:32], fields[32:1120], fields[1121:]
    parts, ss_m = kem(d, z, ct_m)
    ss_x = x_shared(x, ct_x)
    eph = next(s for s in (draw(32, n) for n in range(40)) if x_public(s) == ct_x)
    label = b"OpenPGPCompositeKDFv1"
    kek = hashlib.sha3_256(ss_m + ss_x + ct_x + x_public(x) + bytes([35]) + label + bytes([len(label)])).digest()
    session = aes_key_unwrap(kek, wrapped)
    assert seipd[:3] == bytes([2, 9, 2])
    info, size = b"\xd2" + seipd[:4], 1 << seipd[3] + 6
    prk = extract(seipd[4:36], session)
    derived = expand(prk, info, 39)
    key, iv = derived[:32], derived[32:]
    ocb, body, tag = AESOCB3(key), seipd[36:-16], seipd[-16:]
    chunks = [body[i : i + size + 16] for i in range(0, len(body), size + 16)]
    nonce = lambda i: iv + i.to_bytes(8, "big")
    inner = b"".join(ocb.decrypt(nonce(i), c, info) for i, c in enumerate(chunks))
    ocb.decrypt(nonce(len(chunks)), tag, info + len(inner).to_bytes(8, "big"))
    ((literal_tag, literal),) = packets(inner)
    assert literal_tag == 11 and literal.endswith(plain) and len(literal) < len(plain) + 20
    parts += scalar("x25519", x) + scalar("x25519-ephemeral", eph) + windows("x25519-shared", ss_x)
    parts += aes_forms("kek", kek) + windows("session-key", session) + windows("prk", prk) + hmac_states("prk", prk)
    parts += aes_forms("message-key", key) + ocb_forms(key)
    return parts


def signature(data, ed, xi, plain):
    ((tag, body),) = packets(data)
    assert tag == 2 and body[0] == 6 and body[2] == 30
    hashed = 8 + int.from_bytes(body[4:8], "big")
    at = hashed + 4 + int.from_bytes(body[hashed : hashed + 4], "big")
    left, salt = body[at : at + 2], body[at + 3 : at + 3 + body[at + 2]]
    ed_sig, dsa_sig = body[-3373:-3309], body[-3309:]
    trailer = body[:hashed] + b"\x06\xff" + hashed.to_bytes(4, "big")
    digest = hashlib.sha3_512(salt + plain + trailer).digest()
    key = Ed25519PrivateKey.from_private_bytes(ed)
    assert digest[:2] == left and key.sign(digest) == ed_sig
    parts = ed25519_forms(ed, digest)
    dsa_parts, dsa_public = mldsa_forms.forms(xi, digest, dsa_sig)
    return parts + dsa_parts, key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw) + dsa_public


def ed25519_forms(ed, message):
    expanded = hashlib.sha512(ed).digest()
    nonce = hashlib.sha512(expanded[32:] + message).digest()
    clamped = bytes([expanded[0] & 248]) + expanded[1:31] + bytes([expanded[31] & 127 | 64])
    num = lambda b: (int.from_bytes(b, "little") % ORDER).to_bytes(32, "little")
    parts = []
    for name, value in [("seed", ed), ("expanded", expanded), ("scalar", clamped), ("scalar-reduced", num(clamped)),
                        ("nonce", num(nonce)), ("nonce-hash", nonce)]:
        parts += windows(f"ed25519-{name}", value)
    return parts


def forms(ed, xi, x, d, z, plain, emit):
    certificate = emit("certificate", b"")
    file = emit("file", pack([certificate]))
    signed = emit("signature", b"")
    parts, public = signature(signed, ed, xi, plain)
    assert public in certificate and x_public(x) + kem_forms.keygen(d)["ek"] in certificate
    parts += message(file, x, d, z, plain) + windows("plain", plain, (0, 128, 240))
    return unique(parts), pack([certificate, file, signed])
