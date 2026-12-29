# Container format (key file)

This document describes the **key file** (`*.key.json`, version 1), the only file format defined by PQKeep. Encrypted files and signatures use the standard formats of age and OpenPGP.

> **Important:** metadata (name, organisation, company, department, account type) and the public key
> are **not encrypted**. They are only protected against modification. Please enter personal data
> deliberately (GDPR).

## Example (shortened)

```json
{
  "magic": "PQKEEP-KEY",
  "format_version": 1,
  "algorithm": "AGE-MLKEM768X25519",
  "key_id": "3f9c…(64 hex characters)…",
  "created_utc": "2026-11-06T20:00:00Z",
  "metadata": {
    "name": "Test User",
    "organization": "Example Org",
    "department": "IT security",
    "account_type": "service"
  },
  "public_key": "…(Base64)…",
  "kdf": {
    "algorithm": "argon2id",
    "version": 19,
    "memory_kib": 262144,
    "iterations": 3,
    "parallelism": 1,
    "salt": "…(Base64, 32 bytes)…"
  },
  "cipher": {
    "algorithm": "aes-256-gcm",
    "nonce": "…(Base64, 12 bytes)…",
    "ciphertext": "…(Base64: private part + 16-byte tag)…"
  }
}
```

## Fields

| Field | Content | Check when reading |
|---|---|---|
| `magic` | `PQKEEP-KEY` | exact |
| `format_version` | `1` | only `1` (downgrade protection); other versions are refused, as is any file with fields unknown to version 1 |
| `algorithm` | `AGE-MLKEM768X25519` (32-byte X-Wing seed for `pqkeep age`, #478), `PGP-MLDSA65ED25519-MLKEM768X25519` (160 bytes of RFC 9980 key material for `pqkeep pgp`, #479), `PGP-MLDSA87ED448-MLKEM1024X448` (209 bytes, the same with level 5, #501) | known ID |
| `key_id` | SHA3-256 of the public key | 64 hex characters, lowercase only; must match the public key |
| `created_utc` | RFC 3339, UTC only: `YYYY-MM-DDThh:mm:ssZ` | strict (no offset, no fractions, valid date, 1970–9999) |
| `metadata.name` | required | 1–128 characters, NFC, no control characters, not only spaces |
| `metadata.organization/company/department` | optional (missing = not set) | like `name` |
| `metadata.account_type` | optional | like `name`, at most 64 characters |
| `public_key` | Base64 | exact length for the algorithm |
| `kdf.*` | Argon2id, version 19 (0x13), m/t/p, salt | m 64 MiB–1 GiB, t 3–10, p 1–16, salt 16–64 bytes |
| `cipher.*` | AES-256-GCM, nonce, ciphertext | nonce 12 bytes; ciphertext = secret length + 16 |

In general: unknown or duplicate fields are rejected, Base64 is strict (standard alphabet with
padding, no non-canonical encodings, no whitespace), file size at most 64 KiB, and malformed input
never leads to a crash (property tests).

## What is encrypted, what is protected?

- **Encrypted:** only the private part: age seed (32 bytes) or OpenPGP key material (160 or 209 bytes).
- **Authenticated (AAD):** all other fields. They are encoded in a fixed order with length prefixes
  (not as JSON text, because JSON can be formatted ambiguously). Any change to metadata, time, key
  ID, public key, KDF parameters or salt makes unlocking fail.
- **Additionally on unlock:** the public key is re-derived from the private part and compared with the stored
  one.
- **Encryption:** Argon2id(passphrase, 32-byte salt) → AES-256-GCM key, 96-bit nonce. Salt, key and nonce are fresh for
  every encryption. The AAD starts with the domain tag `PQKeep/protect/v1`; the nonce is bound by GCM. A wrong
  passphrase and tampering are deliberately indistinguishable.

### Exact bytes

`u32` and `u64` are little endian; `field(x)` is the length of `x` as `u64`, followed by `x`.

- **Key:** Argon2id version 0x13 over the passphrase (Unicode NFKC, UTF-8) and the salt, 32 bytes, no secret and no
  associated data.
- **Ciphertext:** AES-256-GCM of the private part, followed by the 16-byte tag.
- **AAD:** `"PQKeep/protect/v1"` and one zero byte, `field(algorithm)`, `memory_kib`, `iterations` and `parallelism` as
  `u32`, `field(salt)`, `field(header)`.
- **`header`:** `field(magic)`, `format_version` as `u32`, `field(key_id as 32 bytes)`, `field(created_utc)`, then `name`,
  `organization`, `company`, `department`, `account_type` in this order (one byte 1 and `field(value)`, or one byte 0 if not
  set), then `field(public_key)`. Text is UTF-8, binary data is not Base64-encoded here.

Fixed example files, valid and invalid, are in
[`keyfile_v1.json`](../crates/pqkeep-container/tests/kat/README.md), written by a program without Rust code.

## File

- Written atomically in a directory that other accounts cannot write to: temporary file next to the
  target → `fsync` → publish. Without overwriting via hard link (fails if the file exists), with
  explicit overwriting via rename. Details, including file systems without hard links:
  [THREAT_MODEL.md](THREAT_MODEL.md#output-targets).
- Mode `0600`. If other accounts could still read the new file (for example on FAT), it is refused
  unless `--allow-unprotected-target` is given. On load there is a warning if group or others may read.
- The container contains no paths.

## Rekey (#109)

`pqkeep rekey` renews only the protection of the same private key file. Format version, header,
key material and key ID stay the same; salt and nonce are fresh. No format migration. Backup/restore,
KDF rules and limits: [KEYS.md](KEYS.md#rekey).
