"""age v1 with mlkem768x25519 (X-Wing in HPKE), decrypted independently of the measured crates."""

import base64
import hashlib
import hmac

import kem_forms
from hybrid_forms import draw, expand, extract, hmac_states, kem, pack, scalar, unique, windows, x_public, x_shared

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
SUITE = b"HPKE" + bytes.fromhex("647a00010003")
INFO = b"age-encryption.org/mlkem768x25519"
CHUNK = 65536


def words(data):
    n = -len(data) * 8 % 5
    v = int.from_bytes(data, "big") << n
    count = (len(data) * 8 + n) // 5
    return [v >> 5 * (count - 1 - i) & 31 for i in range(count)]


def bech32(hrp, data):
    def polymod(values):
        chk = 1
        for v in values:
            top, chk = chk >> 25, (chk & 0x1FFFFFF) << 5 ^ v
            for i, g in enumerate((0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)):
                chk ^= g if top >> i & 1 else 0
        return chk

    prefix = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]
    check = polymod(prefix + words(data) + [0] * 6) ^ 1
    return hrp + "1" + "".join(CHARSET[w] for w in words(data) + [check >> 5 * (5 - i) & 31 for i in range(6)])


def keystream(key, nonce, counter, length=32):
    cipher = Cipher(algorithms.ChaCha20(key, counter.to_bytes(4, "little") + nonce), None)
    return cipher.encryptor().update(bytes(length))


def aead_forms(name, key, nonce):
    return windows(name + "-poly-key", keystream(key, nonce, 0)) + windows(name + "-stream", keystream(key, nonce, 1), (0, 24))


def hpke(shared):
    """Key schedule, base mode."""
    ext = lambda salt, label, ikm: extract(salt, b"HPKE-v1" + SUITE + label + ikm)
    context = b"\0" + ext(b"", b"psk_id_hash", b"") + ext(b"", b"info_hash", INFO)
    secret = ext(shared, b"secret", b"")
    exp = lambda label, n: expand(secret, n.to_bytes(2, "big") + b"HPKE-v1" + SUITE + label + context, n)
    return secret, exp(b"key", 32), exp(b"base_nonce", 12), exp(b"exp", 32)


def header(file):
    """Stanza for our key, MAC, payload."""
    end = file.index(b"\n--- ")
    stop = file.index(b"\n", end + 1)
    decode = lambda s: base64.b64decode(s + b"=" * (-len(s) % 4))
    start = file.index(b"-> mlkem768x25519 ")
    line, body = file[start:].split(b"\n")[:2]
    return decode(line.split(b" ")[2]), decode(body), file[: end + 4], decode(file[end + 5 : stop]), file[stop + 1 :]


def nonce(i, last):
    return i.to_bytes(11, "big") + bytes([last])


def payload(key, data):
    chunks = [data[i : i + CHUNK + 16] for i in range(0, len(data), CHUNK + 16)]
    aead = ChaCha20Poly1305(key)
    return b"".join(aead.decrypt(nonce(i, i == len(chunks) - 1), c, None) for i, c in enumerate(chunks))


def forms(seed, plain, emit):
    expanded = hashlib.shake_256(seed).digest(96)
    d, z, x = expanded[:32], expanded[32:64], expanded[64:]
    text = bech32("age-secret-key-pq-", seed).upper().encode()
    recipient = bech32("age1pq", kem_forms.keygen(d)["ek"] + x_public(x)).encode()
    inputs = [bytes(b ^ 255 for b in text), recipient]
    file = emit("file", pack(inputs))

    enc, body, signed, mac, rest = header(file)
    kem_parts, ss_m = kem(d, z, enc[:1088])
    ct_x, ss_x = enc[1088:], x_shared(x, enc[1088:])
    eph = next(s for s in (draw(64, n)[32:] for n in range(20)) if x_public(s) == ct_x)
    shared = hashlib.sha3_256(ss_m + ss_x + ct_x + x_public(x) + b"\\.//^\\").digest()
    secret, key, base, exporter = hpke(shared)
    file_key = ChaCha20Poly1305(key).decrypt(base, body, None)
    prk_header, prk_payload = extract(b"", file_key), extract(rest[:16], file_key)
    mac_key, payload_key = expand(prk_header, b"header", 32), expand(prk_payload, b"payload", 32)
    assert hmac.digest(mac_key, signed, "sha256") == mac
    assert payload(payload_key, rest[16:]) == plain
    # A last chunk without content: never written by age, but any sender can.
    aead = ChaCha20Poly1305(payload_key)
    chunks = [aead.encrypt(nonce(i, 0), plain[i * CHUNK : (i + 1) * CHUNK], None) for i in range(2)]
    empty = file[: -len(rest)] + rest[:16] + b"".join(chunks) + aead.encrypt(nonce(2, 1), b"", None)

    parts = windows("seed", seed) + windows("identity-text", text[19:]) + windows("identity-words", bytes(words(seed)))
    parts += windows("expanded-x", x) + scalar("x25519", x) + scalar("x25519-ephemeral", eph)
    parts += kem_parts + windows("x25519-shared", ss_x) + windows("xwing-shared", shared)
    for name, value in [("hpke-secret", secret), ("hpke-key", key), ("hpke-nonce", base), ("hpke-exporter", exporter),
                        ("file-key", file_key), ("prk-header", prk_header), ("prk-payload", prk_payload),
                        ("mac-key", mac_key), ("payload-key", payload_key)]:
        parts += windows(name, value)
    for name, value in [("hpke-secret", secret), ("prk-header", prk_header), ("prk-payload", prk_payload), ("mac-key", mac_key)]:
        parts += hmac_states(name, value)
    parts += aead_forms("hpke", key, base)
    parts += aead_forms("chunk0", payload_key, nonce(0, 0)) + aead_forms("chunk1", payload_key, nonce(1, 0))
    parts += aead_forms("chunk2", payload_key, nonce(2, 1))
    parts += windows("plain", plain, (0, 128, 240))
    at = file.index(b"\n--- ") + 5
    bad_mac = file[:at] + (b"B" if file[at : at + 1] == b"A" else b"A") + file[at + 1 :]
    return unique(parts), pack([*inputs, file, empty, bad_mac])
