#!/usr/bin/env python3
"""Writes `keyfile_v1.json`: key files of format version 1, built from docs/KEY_CONTAINER.md without any Rust code.

Argon2id from the system library libargon2, AES-256-GCM from Python `cryptography`, SHA3-256 from `hashlib`.
Public synthetic test data only: fixed byte patterns, no real keys.

Usage: python3 crates/pqkeep-container/tests/kat/keyfile_v1.py [--dry-run]
    --dry-run  only compare with the existing file
"""
import base64
import ctypes
import hashlib
import json
from pathlib import Path
import struct
import sys
import unicodedata

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

TARGET = Path(__file__).with_name("keyfile_v1.json")
ARGON2_I, ARGON2_ID = 1, 2
OPTIONAL = ("organization", "company", "department", "account_type")
FULL = {
    "header": {"name": "Jörg Example", "organization": "Example Org", "company": "Example Ltd",
               "department": "IT security", "account_type": "service"},
    "created": "2026-11-06T20:00:00Z", "phrase": "ﬁxed Test Phrase Ａ No. 1", "kdf": (65536, 3, 1), "salt": 32,
}
MINIMAL = {
    "header": {"name": "A"}, "created": "1970-01-01T00:00:00Z", "phrase": "Fixed Test Phrase No. 2",
    "kdf": (65537, 4, 2), "salt": 16,
}


def pattern(length: int, factor: int, offset: int) -> bytes:
    return bytes((i * factor + offset) & 255 for i in range(length))


def field(data: bytes) -> bytes:
    """Length as u64 little endian, then the data."""
    return struct.pack("<Q", len(data)) + data


def argon2(phrase: bytes, salt: bytes, kdf: tuple[int, int, int], variant: int) -> bytes:
    library = ctypes.CDLL("libargon2.so.1")
    size, u32 = ctypes.c_size_t, ctypes.c_uint32
    library.argon2_hash.argtypes = [u32, u32, u32, ctypes.c_char_p, size, ctypes.c_char_p, size, ctypes.c_void_p, size,
                                    ctypes.c_void_p, size, ctypes.c_int, u32]
    out = ctypes.create_string_buffer(32)
    memory, passes, lanes = kdf
    code = library.argon2_hash(passes, memory, lanes, phrase, len(phrase), salt, len(salt), out, 32, None, 0, variant, 0x13)
    if code:
        raise SystemExit(f"libargon2: error {code}")
    return out.raw


def header_bytes(case: dict, key_id: bytes, public: bytes, version: int) -> bytes:
    out = field(b"PQKEEP-KEY") + struct.pack("<I", version) + field(key_id) + field(case["created"].encode())
    out += b"\x01" + field(case["header"]["name"].encode())
    for name in OPTIONAL:
        value = case["header"].get(name)
        out += b"\x00" if value is None else b"\x01" + field(value.encode())
    return out + field(public)


def key_file(case: dict, variant=ARGON2_ID, domain=b"PQKeep/protect/v1\0", version=1, bind_header=True) -> dict:
    content, algorithm = pattern(32, 29, 3), "TEST-SHA3-256"
    public = hashlib.sha3_256(content).digest()  # rule of the test key kind
    key_id = hashlib.sha3_256(public).digest()
    salt, nonce = pattern(case["salt"], 17, 5), pattern(12, 19, 11)
    header = header_bytes(case, key_id, public, version) if bind_header else b""
    aad = domain + field(algorithm.encode()) + struct.pack("<III", *case["kdf"]) + field(salt) + field(header)
    derived = argon2(unicodedata.normalize("NFKC", case["phrase"]).encode(), salt, case["kdf"], variant)
    text = {name: base64.b64encode(data).decode() for name, data in (
        ("public", public), ("salt", salt), ("nonce", nonce),
        ("ciphertext", AESGCM(derived).encrypt(nonce, content, aad)))}
    memory, passes, lanes = case["kdf"]
    return {
        "magic": "PQKEEP-KEY", "format_version": version, "algorithm": algorithm, "key_id": key_id.hex(),
        "created_utc": case["created"], "metadata": case["header"], "public_key": text["public"],
        "kdf": {"algorithm": "argon2id", "version": 0x13, "memory_kib": memory, "iterations": passes,
                "parallelism": lanes, "salt": text["salt"]},
        "cipher": {"algorithm": "aes-256-gcm", "nonce": text["nonce"], "ciphertext": text["ciphertext"]},
    }


def document() -> dict:
    def entry(name, case, **changes):
        return {"name": name, "phrase": case["phrase"], "file": key_file(case, **changes)}
    return {
        "source": "keyfile_v1.py; content = 32 bytes (i*29+3)&255",
        "valid": [entry("all metadata, phrase changed by NFKC", FULL),
                  entry("name only, 16-byte salt, 2 lanes", MINIMAL)],
        "undecryptable": [entry("Argon2i instead of Argon2id", MINIMAL, variant=ARGON2_I),
                          entry("other domain tag", MINIMAL, domain=b"PQKeep/protect/v2\0"),
                          entry("header not authenticated", MINIMAL, bind_header=False)],
        "unsupported": [entry(f"format version {version}", MINIMAL, version=version) for version in (0, 2)],
    }


def main(arguments: list[str]) -> int:
    if arguments not in ([], ["--dry-run"]):
        raise SystemExit("Usage: keyfile_v1.py [--dry-run]")
    text = json.dumps(document(), indent=1, ensure_ascii=True) + "\n"
    if arguments:
        same = TARGET.exists() and TARGET.read_text() == text
        print("unchanged" if same else "differs")
        return 0 if same else 1
    TARGET.write_text(text)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
