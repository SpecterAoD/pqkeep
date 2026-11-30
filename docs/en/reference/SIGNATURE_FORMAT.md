# Signature file format (`.pqsig`)

**English** | [Deutsch](../../de/reference/SIGNATURE_FORMAT.md)

Detached signature of any file with **ML-DSA-87** (FIPS 204) over the **SHA3-512** (FIPS 202) of its
content (SPEC section 9, U1). Usually stored as `<file>.pqsig` next to the file. Commands:
`pqkeep sign --key k.key.json <file>` and `pqkeep verify --pub k.pub.json <file>` (output
`[VERIFIED]`/`[INVALID]`, exit code 0 or 7); library: `pqkeep::sign`.

> Embedded instead of detached: since #44 an encrypted `.pqkf` can carry a sender signature itself
> (`pqkeep encrypt --sign-with`, format v3, [V3_SIGNED.md](V3_SIGNED.md)). `.pqsig` remains for any file,
> encrypted or not.

## What the signature proves – and what it does not

- **Proves:** the file is unchanged since signing, and the holder of the private key with the stated key
  ID signed it.
- **Does not prove who that holder is.** The signer's fingerprint (key ID) has to be confirmed through a
  second channel (in person, by phone, a known web page).
- **Not a qualified electronic signature under eIDAS** (that would need a qualified certificate and a
  trust service provider); it is therefore not "legally binding" in the legal sense.
- **Timestamp:** the signer's claim according to their system clock, signed and therefore not changeable
  afterwards – but not a trusted proof of time.
- **File name:** not signed. A renamed file stays validly signed.

## Layout (JSON, UTF-8, at most 16 KiB)

```json
{
  "magic": "PQKEEP-SIG",
  "format_version": 1,
  "algorithm": "ML-DSA-87",
  "key_id": "<64 hex characters: SHA3-256 of the public key>",
  "hash_algorithm": "SHA3-512",
  "file_sha3_512": "<128 hex characters>",
  "file_size": 12345,
  "created_utc": "2026-11-08T12:00:00Z",
  "context": "PQKeep/sig/v1",
  "signature": "<Base64, 4627 bytes>"
}
```

Unknown or missing fields, upper-case letters in hex, non-canonical Base64, wrong lengths and timestamps
outside `YYYY-MM-DDThh:mm:ssZ` are rejected. Other values for `format_version`, `algorithm` or
`hash_algorithm` yield "not supported" (no downgrade, ML-DSA-87 only).

## Signed message

What is signed is **not** the JSON bytes (they can be formatted ambiguously) but this fixed byte
sequence. `L(x)` = length of `x` as u64 little endian, followed by `x`:

```
L("PQKEEP-SIG") | format_version u32 LE = 1 | L("ML-DSA-87") | L(key_id, 32 bytes)
| L("SHA3-512") | L(SHA3-512, 64 bytes) | file_size u64 LE | L(created_utc)
```

ML-DSA-87 "hedged" (randomised) with the FIPS 204 context string `PQKeep/sig/v1` (domain separation).
After signing, the signature is cross-checked immediately (protection against computation/memory errors).

## Verification

1. The public key must be ML-DSA-87, otherwise "not supported".
2. `key_id` must match the public key.
3. The file is read in 64 KiB blocks (never completely in memory); SHA3-512 and size must match.
4. ML-DSA-87 verification of the message with the context string.

If 2–4 fail, the result is uniformly **"signature invalid"** – deliberately without distinction.

## Tests

`tests/sign_roundtrip.rs` (SHA3-512 test vectors from FIPS 202, block boundaries, empty and large data,
renaming), `tests/sign_tamper.rs` (every file change, sample over all signature bytes, timestamp/hash/size/
key ID swapped, wrong key), `tests/sign_reject.rs` (strict parsing, wrong key types),
`src/sign/format_tests.rs` (fixed byte pattern of the signed message).
