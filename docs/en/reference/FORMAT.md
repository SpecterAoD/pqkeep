# Container format (key file)

> **Note (0.2.0):** PQKeep supports Linux only. Windows and desktop parts described here (context menu, dialogs, menu, `pqkeepw`) are frozen until after 1.0 and kept in the branch `archive/windows-desktop` ([ADR Linux server first](../development/ADR_LINUX_SERVER_FIRST.md)).

**English** | [Deutsch](../../de/reference/FORMAT.md)

> This document describes the **key file** (`*.key.json`, version 1). With a factor file, key file version 2 is written ([V2_DRAFT.md](V2_DRAFT.md)). Encrypted files (`.pqkf`): [FILE_FORMAT.md](FILE_FORMAT.md).

> **Important:** metadata (name, organisation, company, department, account type) and the public key
> are **not encrypted**. They are only protected against modification. Please enter personal data
> deliberately (GDPR).

## Example (shortened)

```json
{
  "magic": "PQKEEP-KEY",
  "format_version": 1,
  "algorithm": "ML-KEM-768",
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
    "parallelism": 8,
    "salt": "…(Base64, 32 bytes)…"
  },
  "cipher": {
    "algorithm": "aes-256-gcm",
    "nonce": "…(Base64, 12 bytes)…",
    "ciphertext": "…(Base64: seed or key + 16-byte tag)…"
  }
}
```

## Fields

| Field | Content | Check when reading |
|---|---|---|
| `magic` | `PQKEEP-KEY` | exact |
| `format_version` | `1` | only `1` (downgrade protection, newer versions: "not supported") |
| `algorithm` | `ML-KEM-512/768/1024`, `ML-DSA-44/65/87`, `AES-256`, `AGE-MLKEM768X25519` (32-byte X-Wing seed for `pqkeep age`, #478), `PGP-MLDSA65ED25519-MLKEM768X25519` (160 bytes of RFC 9980 key material for `pqkeep pgp`, #479) | known ID |
| `key_id` | ML-KEM/ML-DSA: SHA3-256 of the public key; AES: 32 random bytes | 64 hex characters, lowercase only; for ML-KEM/ML-DSA it must match the public key |
| `created_utc` | RFC 3339, UTC only: `YYYY-MM-DDThh:mm:ssZ` | strict (no offset, no fractions, valid date, 1970–9999) |
| `metadata.name` | required | 1–128 characters, NFC, no control characters, not only spaces |
| `metadata.organization/company/department` | optional (missing = not set) | like `name` |
| `metadata.account_type` | optional | like `name`, at most 64 characters |
| `public_key` | Base64; AES: empty | exact length per FIPS 203/204 |
| `kdf.*` | Argon2id, version 19 (0x13), m/t/p, salt | m 64 MiB–1 GiB, t 3–10, p 1–16, salt 16–64 bytes |
| `cipher.*` | AES-256-GCM, nonce, ciphertext | nonce 12 bytes; ciphertext = secret length + 16 |

In general: unknown or duplicate fields are rejected, Base64 is strict (standard alphabet with
padding, no non-canonical encodings, no whitespace), file size at most 64 KiB, and malformed input
never leads to a crash (property tests).

## What is encrypted, what is protected?

- **Encrypted:** only the private part: ML-KEM seed (64 bytes), ML-DSA seed (32 bytes) or AES-256
  key (32 bytes).
- **Authenticated (AAD):** all other fields. They are encoded in a fixed order with length prefixes
  (not as JSON text, because JSON can be formatted ambiguously). Any change to metadata, time, key
  ID, public key, KDF parameters or salt makes unlocking fail.
- **Additionally on unlock:** the public key is re-derived from the seed and compared with the stored
  one.
- **Random key ID for AES:** a hash of the key would allow a guessed key to be verified without the
  passphrase.

## File

- Written atomically: temporary file in the target directory → `fsync` → publish. Without
  overwriting via hard link (fails atomically if the file exists), with explicit overwriting via
  rename. On file systems without hard links (for example FAT) check + rename (not atomic).
- **Linux:** mode `0600`; a warning on load if group or others may read.
- **Windows:** secret files are created with a protected owner-and-SYSTEM ACL, checked before
  writing. Public files and ciphertext still inherit the target folder's permissions. Volumes
  without persistent ACLs are refused for secret files unless the library caller explicitly opts
  in with `files::allow_unprotected_target(true)`. The CLI asks interactively with No preselected;
  batch and JSON require `--allow-unprotected-target`.
- The container contains no paths.

## Public key file (`*.pub.json`)

For sharing (for example so others can encrypt files for you): `magic` = `PQKEEP-PUB`,
`format_version`, `algorithm` (ML-KEM/ML-DSA only), `key_id`, `created_utc`, `metadata`,
`public_key`. It contains **nothing secret** (no `kdf`, no `cipher`). The file is **not signed**:
whether the key really belongs to the named person has to be confirmed through a second channel via
the fingerprint (`pqkeep inspect`). The file contains no signature itself, but like any file it can be
signed with `pqkeep sign`.

## Rekey (#109)

`pqkeep rekey` renews only the protection of the same private key file. Format version, header,
key material and key ID stay the same; salt and nonce are fresh. No format migration. Backup/restore,
KDF rules and limits: [REKEY.md](../user/REKEY.md).
