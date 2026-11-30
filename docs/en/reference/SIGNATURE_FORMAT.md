# Signature file format (`.pqsig`)

**English** | [Deutsch](../../de/reference/SIGNATURE_FORMAT.md)

> Embedded instead of detached: since #44 an encrypted `.pqkf` can carry a sender signature itself
> (`pqkeep encrypt --sign-with`, format v3, [V3_SIGNED.md](V3_SIGNED.md)). `.pqsig` remains for any
> file, encrypted or not.

Detached signature of any file with **ML-DSA-87** (FIPS 204) over the **SHA3-512** (FIPS 202) of its
content (SPEC section 9, U1), usually stored as `<file>.pqsig`. Library only (`pqkeep::sign`);
commands `pqkeep sign --key k.key.json <file>` and `pqkeep verify --pub k.pub.json <file>`
(`[VERIFIED]`/`[INVALID]`, exit code 0 or 7); library: `pqkeep::sign`.

**What it proves:** the file is unchanged and was signed by the holder of the private key with the given
key ID. **It does not prove who that is** – confirm the signer's fingerprint (key ID) through a second
channel. **Not a qualified electronic signature under eIDAS.** The timestamp is the signer's claim
(signed, so it cannot be changed later, but not a trusted proof of time). The file name is not signed.

**Layout:** JSON (UTF-8, at most 16 KiB) with the fields shown above; unknown or missing fields, upper-case
hex, non-canonical Base64, wrong lengths and non-strict timestamps are rejected. Other values for
`format_version`, `algorithm` or `hash_algorithm` yield "unsupported" (no downgrade, ML-DSA-87 only).

**Signed message:** not the JSON bytes but the fixed length-prefixed byte sequence shown above
(`L(x)` = u64 LE length followed by `x`). Hedged ML-DSA-87 with FIPS 204 context string `PQKeep/sig/v1`;
each new signature is verified immediately (fault protection).

**Verification:** public key must be ML-DSA-87 (else "unsupported"); `key_id` must match it; the file is
hashed in 64 KiB blocks (never held in memory as a whole) and SHA3-512 and size must match; finally the
ML-DSA-87 check. Failures in these steps uniformly yield **"signature invalid"**, deliberately without
distinction.

**Tests:** see the list above (FIPS 202 vectors, block borders, tampering of every signed field, sampled
signature bytes, wrong keys, strict parsing, fixed message layout).
