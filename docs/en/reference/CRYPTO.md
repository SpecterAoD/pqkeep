# Cryptography

**English** | [Deutsch](../../de/reference/CRYPTO.md)

> This document covers the basic design (format v1). Later format versions (v2–v4) are described in the [format overview](FILE_FORMAT.md#versions-at-a-glance).

**Algorithms:** ML-KEM-512/768/1024 (FIPS 203, default 768) via [`pqkeep-ml-kem`](https://crates.io/crates/pqkeep-ml-kem) 0.3.4; ML-DSA-44/65/87
(FIPS 204, default 65, hedged signing) via [`pqkeep-ml-dsa`](https://crates.io/crates/pqkeep-ml-dsa) 0.1.2; AES-256 key generation and AES-256-GCM via
[`pqkeep-aes-gcm`](https://crates.io/crates/pqkeep-aes-gcm) 0.11.1; Argon2id (RFC 9106, multi-core) via [`pqkeep-argon2`](https://crates.io/crates/pqkeep-argon2) 0.6.0; OS CSPRNG only via `getrandom`;
`zeroize` for secrets. Detached file signatures (`.pqsig`): ML-DSA-87 over the streamed SHA3-512 of the
file, context `PQKeep/sig/v1` (see SIGNATURE_FORMAT.md).

The `pqkeep-…` crates are narrowly patched copies of the RustCrypto originals (memory hardening;
algorithms, constants and output bytes unchanged). Sources and changes: [`vendor/README.md`](../../../vendor/README.md).

**Why RustCrypto:** pure Rust from a single project, seed API, `ZeroizeOnDrop` private keys, no secrets
in `Debug`, no open RustSec advisories for the versions used, MIT/Apache-2.0. `libcrux` is formally
verified but still 0.0.x and had four ML-DSA advisories in 2026 (all fixed). Crypto logic is confined to
`src/crypto/`, so switching later remains possible. MSRV 1.88 (`ml-kem`/`ml-dsa` need 1.87, `proptest` 1.88 so tests run on the MSRV too).

**Private key storage:** ML-KEM 64-byte seed, ML-DSA 32-byte seed, AES 32-byte key; expanded keys are
re-derived on load. Protection: Argon2id(passphrase, 32-byte salt) → AES-256-GCM key, 96-bit nonce;
salt, key and nonce are fresh for **every** encryption. AAD covers domain tag, algorithm ID, m/t/p, salt
and caller metadata (length-prefixed). Wrong passphrase and tampering are deliberately indistinguishable.

**Argon2id parameters:** `standard` 256 MiB / t=3, `hardened` 1 GiB / t=4, p = cores (max. 8). Accepted
range for creating and reading: 64 MiB…1 GiB, t 3…10, p 1…16; checked **before** derivation (downgrade
and DoS protection).

**Limitations:** not FIPS 140 validated, not externally audited; zeroization is best effort (compiler
copies, swap, core dumps; see MEMORY_HARDENING.md for page locking and core dump suppression); internal intermediate values of the crates are
outside our control (we rely on their zeroize support); ML-KEM encapsulation aborts if the OS RNG fails; constant time is a goal of the crates, not a
guarantee for the target hardware. **Anonymous recipients are EXPERIMENTAL** (`--anonymous-recipients`,
format v4, #316): slots carry no recipient ID; that an ML-KEM-1024 ciphertext reveals nothing about the public
key (ANO-CCA) is proven for **Kyber round 3** (Maram/Xagawa, ePrint 2022/1696; Grubbs/Maram/Paterson, Eurocrypt
2022; Xagawa, ePrint 2021/1323) but **not established in published work for final FIPS 203**, which changes
key-derivation steps the proof models. Research/expert analysis in #340; until then a warning on every use; included in
"privacy high" (ML-KEM-1024 only) with an "experimental" notice and deselection (`--no-anonymous-recipients`, question in the menu). Robustness: a wrong key yields only randomness via implicit rejection and the wrap
fails AES-GCM authentication; the number of slots stays visible. **Hidden sender** (`--hide-sender`, format v4, #316): the
ML-DSA-87 signature lives in the encrypted trailer and covers the header, SHA3-512 of the plaintext (incl.
padding) and both lengths. Whoever can decrypt sees the sender. A recipient knows the file key and can
re-encrypt the stream, but the signature stays valid only if the header (incl. slots and key commitment),
plaintext and lengths are unchanged – re-wrapping for others fails. The visible bit
(and about 7 KB of size) reveals that a sender is hidden.

**File encryption building blocks:** STREAM construction with AES-256-GCM (64 KiB chunks, nonce = 7-byte prefix ‖ counter ‖ last flag) and file-key wrapping via Argon2id (passphrase) or ML-KEM → HKDF-SHA3-256 (recipient); the HKDF wiring is checked against an independently computed reference value.

**Known-answer tests:** NIST ACVP (ML-KEM keyGen, ML-DSA keyGen/sigVer), Wycheproof (ML-KEM
decapsulation from seed incl. implicit rejection and invalid lengths; NIST decaps vectors need the
expanded key, which our seed-only API deliberately does not accept), RFC 9106 Argon2id vector against
the internal core (32 KiB is below our public minimum) and reference-implementation vectors through the
public `derive()`. A round trip alone would not detect e.g. Argon2i used instead of Argon2id; this was
confirmed by a mutation test.

**Decisions before the first beta:** no hybrid scheme (X25519 + ML-KEM) yet – ML-KEM is standardised
(FIPS 203); a hybrid would double key formats, tests and attack surface for a file tool without a
real-time protocol; re-evaluation in issue #56. No built-in TLS – the API listens on 127.0.0.1 by
default and relies on a reverse proxy for network access. The optional second factor came after the beta as a
factor file with its own format version 2 (issues #39–#41, [V2_DRAFT.md](V2_DRAFT.md)); without
`--factor-file` everything stays v1.
