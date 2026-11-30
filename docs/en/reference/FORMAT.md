# Container format (key file)

**English** | [Deutsch](../../de/reference/FORMAT.md)

> **Important:** metadata (name, organisation, company, department, account type) and the public key
> are **not encrypted**, only protected against modification. Be deliberate with personal data.

**Fields:** `magic` (`PQKEEP-KEY`), `format_version` (only `1`; downgrade protection),
`algorithm`, `key_id` (SHA3-256 of the public key for ML-KEM/ML-DSA, 32 random bytes for AES;
lowercase hex, checked against the public key), `created_utc` (strict RFC 3339 UTC
`YYYY-MM-DDThh:mm:ssZ`), `metadata` (name required, others optional; 1–128 characters, account type
≤ 64, NFC, no control characters), `public_key` (Base64, exact FIPS length, empty for AES),
`kdf` (Argon2id v19, m 64 MiB–1 GiB, t 3–10, p 1–16, salt 16–64 bytes), `cipher` (AES-256-GCM,
12-byte nonce, ciphertext = secret length + 16).

**Parsing:** unknown/duplicate fields rejected, strict Base64 (no non-canonical encodings), max
64 KiB, never panics (property tests).

**Encrypted vs. authenticated:** only the seed/AES key is encrypted; every other field is bound as
AAD using a length-prefixed binary encoding (not the JSON text). On unlock, the public key is
re-derived from the seed and compared. AES key IDs are random so that a guessed key cannot be
verified without the passphrase.

**Files:** atomic write (temp file in target directory, fsync, hard link without overwrite / rename
with explicit overwrite; FAT fallback check + rename). Linux mode `0600` and a warning when loading
group/world-readable files. On Windows the file inherits the directory ACL; store keys in the user
profile. No paths inside the container.

**Public key file (`*.pub.json`):** magic `PQKEEP-PUB`, ML-KEM/ML-DSA only, contains nothing
secret. Not signed – confirm the fingerprint with the owner through a second channel.

## Rekey (#109)

`pqkeep rekey` renews protection of the same private key file only. Format version,
header, key material and ID stay unchanged; salt/nonce are fresh. No format migration.
Backup/restore, KDF policy and limits: [REKEY.md](../user/REKEY.md).

> This document describes the **key file** (`*.key.json`, version 1). With a factor file, key file version 2 is written ([V2_DRAFT.md](V2_DRAFT.md)). Encrypted files (`.pqkf`): [FILE_FORMAT.md](FILE_FORMAT.md).
