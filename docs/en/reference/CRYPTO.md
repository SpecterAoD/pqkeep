# Cryptography

**English** | [Deutsch](../../de/reference/CRYPTO.md)

> This document covers the basic design (format v1). Later format versions (v2–v4) are described in the [format overview](FILE_FORMAT.md#versions-at-a-glance).

## Algorithms

| Purpose | Algorithm | Crate (version) |
|---|---|---|
| Key exchange | ML-KEM-512/768/1024 (FIPS 203), default ML-KEM-768 | [`pqkeep-ml-kem`](https://crates.io/crates/pqkeep-ml-kem) 0.3.4 |
| Signatures | ML-DSA-44/65/87 (FIPS 204), default ML-DSA-65, "hedged" (randomised) | [`pqkeep-ml-dsa`](https://crates.io/crates/pqkeep-ml-dsa) 0.1.2 |
| Symmetric | AES-256 (key generation), AES-256-GCM (protecting private keys) | [`pqkeep-aes-gcm`](https://crates.io/crates/pqkeep-aes-gcm) 0.11.1 |
| Key derivation | Argon2id (RFC 9106), version 0x13, multi-core (`parallel`) | [`pqkeep-argon2`](https://crates.io/crates/pqkeep-argon2) 0.6.0 |
| Randomness | OS CSPRNG only | `getrandom` 0.4.3 |
| Streaming (files) | STREAM construction with AES-256-GCM, 64 KiB chunks, nonce = 7-byte prefix ‖ counter ‖ last flag | [`pqkeep-aes-gcm`](https://crates.io/crates/pqkeep-aes-gcm) 0.11.1 |
| Wrapping the file key | Passphrase: Argon2id; recipient: ML-KEM → HKDF-SHA3-256 (salt = KEM ciphertext, info = domain ‖ recipient ID) | [`pqkeep-hkdf`](https://crates.io/crates/pqkeep-hkdf) 0.13.0, [`pqkeep-sha3`](https://crates.io/crates/pqkeep-sha3) 0.12.0 |
| File signatures (`.pqsig`) | ML-DSA-87 over the SHA3-512 of the file (streamed), context `PQKeep/sig/v1` ([SIGNATURE_FORMAT.md](SIGNATURE_FORMAT.md)) | [`pqkeep-ml-dsa`](https://crates.io/crates/pqkeep-ml-dsa) 0.1.2, [`pqkeep-sha3`](https://crates.io/crates/pqkeep-sha3) 0.12.0 |
| Erasing secrets | `Zeroize`/`ZeroizeOnDrop` | `zeroize` 1.9.1 |

The `pqkeep-…` crates are narrowly patched copies of the RustCrypto originals (memory hardening;
algorithms, constants and output bytes unchanged). Sources and changes: [`vendor/README.md`](../../../vendor/README.md).

## Why these crates

RustCrypto (`ml-kem`
, `ml-dsa`, `aes-gcm`, `argon2`) and `libcrux` were evaluated (as of 2026-11-06,
crates.io and the RustSec database).

- **RustCrypto chosen:** pure Rust implementations from one project, shared base types, seed
  interface (`from_seed`/`to_seed`), private keys are `ZeroizeOnDrop`, `Debug` prints no secrets. No
  open RustSec advisories for the versions used (RUSTSEC-2025-0144 for `ml-dsa` is fixed from
  0.1.0-rc.3, RUSTSEC-2023-0096 for `aes-gcm` from 0.10.3). Licences MIT/Apache-2.0.
- **`libcrux` not chosen:** formally verified, but version 0.0.x and four RustSec advisories on ML-DSA
  in 2026 (among them a faulty check during verification), all fixed since. A later switch stays
  possible because cryptographic logic lives only in `src/crypto/`.
- **MSRV 1.88:** [`pqkeep-ml-kem`](https://crates.io/crates/pqkeep-ml-kem) 0.3.4 and [`pqkeep-ml-dsa`](https://crates.io/crates/pqkeep-ml-dsa) 0.1.2 need 1.87; 1.88 because of `proptest` (tests should run on the MSRV).

## Storing private keys

- ML-KEM: 64-byte seed (`d ‖ z`), ML-DSA: 32-byte seed (ξ), AES: 32-byte key. The expanded key is
  re-derived on load.
- Protection (`crypto::protect`): Argon2id(passphrase, 32-byte salt) → AES-256-GCM key, 96-bit nonce.
  Salt, key and nonce are fresh for **every** encryption.
- Authenticated as AAD: domain tag `PQKeep/protect/v1`, algorithm ID, m/t/p, salt and the caller's
  metadata (length prefixes, fixed order). The nonce is bound by GCM.
- Wrong passphrase and tampering are deliberately indistinguishable (`Error::Decrypt`).

## Argon2id parameters

| | m (memory) | t | p |
|---|---|---|---|
| Profile `standard` | 256 MiB | 3 | cores, max. 8 |
| Profile `hardened` | 1 GiB | 4 | cores, max. 8 |
| accepted (creating and reading) | 64 MiB … 1 GiB | 3 … 10 | 1 … 16 |

Parameters that are too weak are rejected on reading as well (downgrade protection); values that are
too high prevent resource exhaustion through manipulated headers. The check happens **before** the
derivation.

#
# Tests

Round trips of all parameter sets, tampering with every single byte of ciphertext/tag/nonce/AAD,
truncated data, wrong passphrase, KDF limits, uniqueness of nonces over 10,000 runs, zeroize.
Known-answer tests (`tests/kat/`, `src/crypto/kdf_tests.rs`):

| What | Source | Checks |
|---|---|---|
| ML-KEM keyGen | NIST ACVP | seed → public key |
| ML-KEM decaps from seed | Wycheproof (C2SP) | decapsulation, **implicit rejection** (exact substitute secret), invalid lengths |
| ML-DSA keyGen / sigVer | NIST ACVP | seed → public key; valid and invalid signatures |
| Argon2id internal | RFC 9106, section 5.3 | variant, version, parameters, secret/AD of the Argon2id core |
| Argon2id public | C reference implementation (argon2-cffi) | `derive()` with our minimum parameters (64 MiB, t=3, p=1 and p=4) |
| SHA3-512 (signatures) | FIPS 202 (empty / "abc" example) | streamed hash across block boundaries |
| HKDF-SHA3-256 internal | independent Python computation (hashlib/hmac, checked against RFC 5869 case 1) | derivation of the wrapping key: hash, roles of salt/IKM/info, domain tag |

Why two Argon2id tests: the RFC vector uses 32 KiB, which is below our minimum, so it runs against the
core internally without the limit check. The reference vector exercises the real public path. A round
trip alone would, for example, not notice an accidentally wrong variant (Argon2i instead of Argon2id),
because encrypting and decrypting make the same mistake; a mutation test confirmed this.

Why Wycheproof instead of NIST for decapsulation: the NIST ACVP vectors provide the private key only in
expanded form, while our interface deliberately accepts only the seed. Wycheproof contains seed-based
cases, including checks of implicit rejection according to FIPS 203.

## Limitations (honestly)

- **Not FIPS 140 validated, not externally audited.** The algorithms correspond to FIPS 203/204, but
  the implementations are not certified.
- **Zeroize is "best effort":** the compiler may create co
pies (registers, stack, moves), the operating
  system may swap memory out or write it to core dumps. Memory pages holding secrets are locked and core
  dumps are disabled (Linux); details and limits in [`MEMORY_HARDENING.md`](MEMORY_HARDENING.md).
- **Intermediate values of the crates:** internal intermediate values of the cryptographic crates are
  outside our control; we rely on their own zeroize support (enabled by feature).
- **Randomness failures:** ML-KEM encapsulation internally uses `UnwrapErr(SysRng)`; if the operating
  system provides no randomness, the process aborts instead of returning an error. On supported systems
  this is practically ruled out.
- **Timing:** the crates aim at constant time; this is not guaranteed for the target hardware.
- **Anonymous recipients are EXPERIMENTAL** (`--anonymous-recipients`, format v4, #316): the slots
  carry no recipient ID; that an ML-KEM-1024 ciphertext reveals nothing about the public key (ANO-CCA)
  is proven for **Kyber round 3** (Maram/Xagawa, ePrint 2022/1696; Grubbs/Maram/Paterson, Eurocrypt 2022;
  Xagawa, ePrint 2021/1323) but **not established in published work for the final standard FIPS 203**,
  which changes key-derivation steps the proof models. Research/expert analysis in #340; until then a
  warning on every use; included in "privacy high" (ML-KEM-1024 only), with an "experimental" notice and
  deselection (`--no-anonymous-recipients`, question in the menu). Robustness: a wrong key yields only
  randomness through implicit rejection and the wrap fails AES-GCM authentication; the number of slots
  stays visible.
- **Hidden sender** (`--hide-sender`, format v4, #316): the ML-DSA-87 signature lives in the encrypted
  trailer and covers the header, the SHA3-512 of the plaintext (including padding) and both lengths.
  Whoever can decrypt the file sees the sender. A recipient knows the file key and can re-encrypt the
  stream, but the signature stays valid only if header (including slots and key commit
ment), plaintext
  and lengths remain unchanged – re-wrapping for others fails. That a sender is hidden is revealed by
  the visible bit (and about 7 KB of size).

## Decisions before the first beta

- **No hybrid scheme (X25519 + ML-KEM) in the beta.** ML-KEM has been standardised since FIPS 203; a
  hybrid additionally protects against an unexpected break of ML-KEM but doubles key formats, tests
  and attack surface. For a tool without a real-time protocol (stored files) simplicity prevails for
  now. Re-evaluation in issue #56 once a format for hybrid keys has become established.

## Hybrid re-evaluation (#56, 2026-12-15)

**Decision (proposed, owner confirmation pending on [#56](https://github.com/SpecterAoD/pqkeep/issues/56)): continue the deferral.**
The pre-beta rationale above stands. As of 2026-12-15 the named trigger ("a format for hybrid
keys has become established") is **not met**: only TLS-specific hybrid key agreement is an RFC;
no general-purpose hybrid KEM has reached RFC status, no draft defines a stable stored-key or
file format, and the drafts disagree on details.

### Standards status (primary sources checked 2026-12-15)

| Document | Status | Scope | Relevance to stored files/keys |
|---|---|---|---|
| [RFC 10024](https://datatracker.ietf.org/doc/rfc10024/) "PQ/T Hybrid Key Agreement for TLS 1.3" (X25519MLKEM768, August 2026) | RFC, Standards Track | TLS 1.3 group only | None: no stored-key or file format |
| [RFC 9954](https://datatracker.ietf.org/doc/rfc9954/) "Hybrid Key Exchange in TLS 1.3" (July 2026) | RFC | TLS 1.3 framework | None |
| [X-Wing, draft-connolly-cfrg-xwing-kem-11](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/) (September 2026) | Internet-Draft, independent stream, no IETF standing | General-purpose hybrid KEM | No RFC; no stable stored-key format |
| [draft-ietf-hpke-pq-05](https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/) (July 2026) | Internet-Draft | PQ/hybrid algorithms for HPKE | Protocol use, no file format |
| [draft-irtf-cfrg-concrete-hybrid-kems-04](https://datatracker.ietf.org/doc/draft-irtf-cfrg-concrete-hybrid-kems/) | Internet-Draft (IRTF) | Combiner constructions | Details unsettled across drafts (e.g. all-zero X25519 rejection handling) |
| [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final) "Transition to Post-Quantum Cryptography Standards" (October 2026) | Final | Transition guidance | ML-KEM remains the approved PQ KEM |
| [NIST SP 800-227](https://csrc.nist.gov/pubs/sp/800/227/final) "Recommendations for Key-Encapsulation Mechanisms" (September 2025) | Final | KEM recommendations | Combiner guidance: bind secrets, ciphertexts and a domain separator (§4.6) |
| [RFC 7748](https://datatracker.ietf.org/doc/rfc7748/) §6.1 | Informational | X25519 | The all-zero shared-secret check is a MAY; a design must make it explicit and fail-closed |

Note: "approved", "secure" and "FIPS-validated" are separate terms; nothing in this section
claims FIPS validation of any PQKeep implementation.

### Measurable re-evaluation triggers

1. A general-purpose X25519 + ML-KEM KEM is published as an RFC with fixed key encodings and a
   fixed all-zero rule (candidates: X-Wing, or HPKE-PQ together with the CFRG concrete-hybrid
   work).
2. A maintained provider that passes [`deny.toml`](../../../deny.toml)/RustSec/advisory checks and supports the locked,
   protected-workspace pattern becomes available (today only the ML-KEM paths have such
   workspaces).
3. Published cryptanalysis weakens confidence in ML-KEM (FIPS 203).

### Minimum conditions for any future hybrid design

- The combiner binds both secrets, both ciphertexts and a domain separator (SP 800-227 §4.6).
- All-zero X25519 shared-secret handling is explicit and fail-closed; no weaker fallback.
- New authenticated algorithm IDs and a new format version or slot type; readers reject unknown
  versions; no automatic downgrade or fallback; v1–v4 files stay readable.
- Protected (locked) memory covers the X25519 secret scalar.
- Own plan, owner approval, tests and Definition of Done per SPEC section 9.

**Implementation is not approved.** It requires its own plan, approval, tests and Definition of
Done. Tracking: [#56](https://github.com/SpecterAoD/pqkeep/issues/56).
- **TLS is not built in** (SPEC 5b mentions optional rustls): by default the API listens only on
  127.0.0.1; for network access a reverse proxy with TLS is intended ([`API.md`](../user/API.md)). This
  keeps the TLS library and its own security advisories out of the program.
- **Optional second factor** (SPEC 5b) came only after the beta as a factor file with its own format
  version 2 (issues #39–#41, [V2_DRAFT.md](V2_DRAFT.md)). For unsigned file/directory encryption without a v4 feature, a single factorless slot uses v1;
  a factor file or multiple slots selects v2.
