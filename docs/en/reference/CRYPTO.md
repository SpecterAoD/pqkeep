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

RustCrypto (`ml-kem`, `ml-dsa`, `aes-gcm`, `argon2`) and `libcrux` were evaluated (as of 2026-11-06,
crates.io and the RustSec database).

- **RustCrypto chosen:** pure Rust implementations from one project, shared base types, seed
  interface (`from_seed`/`to_seed`), private keys are `ZeroizeOnDrop`, `Debug` prints no secrets. No
  open RustSec advisories for the versions used (RUSTSEC-2025-0144 for `ml-dsa` is fixed from
  0.1.0-rc.3, RUSTSEC-2023-0096 for `aes-gcm` from 0.10.3). Licences MIT/Apache-2.0.
- **`libcrux` not chosen:** formally verified, but version 0.0.x and four RustSec advisories on ML-DSA
  in 2026 (among them a faulty check during verification), all fixed since. A later switch stays
  possible because cryptographic logic lives only in `src/crypto/`.
- **MSRV 1.89:** [`pqkeep-ml-kem`](https://crates.io/crates/pqkeep-ml-kem) 0.3.4 and [`pqkeep-ml-dsa`](https://crates.io/crates/pqkeep-ml-dsa) 0.1.2 need 1.87; 1.88 because of `proptest` (tests should run on the MSRV); 1.89 since #479 because rPGP 0.23 (OpenPGP RFC 9980) requires it.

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

## Tests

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
- **Zeroize is "best effort":** the compiler may create copies (registers, stack, moves), the operating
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
  stream, but the signature stays valid only if header (including slots and key commitment), plaintext
  and lengths remain unchanged – re-wrapping for others fails. That a sender is hidden is revealed by
  the visible bit (and about 7 KB of size).

## Decisions before the first beta

- **Historical decision for the 0.1 betas:** no X25519 + ML-KEM hybrid scheme was implemented.
  This is superseded as the direction for new work by the accepted
  [Linux server first ADR](../development/ADR_LINUX_SERVER_FIRST.md) of 2026-12-17.
  The released `0.2.0-beta.1` still uses ML-KEM-only recipient encryption.
  Hybrid support is planned, not a protection already provided by this release.
- **TLS is not built in yet:** built-in TLS must be TLS 1.3 with hybrid key exchange (SPEC 5b and 8a, #211). By default the API listens only on
  127.0.0.1; for network access a reverse proxy with TLS is intended ([`API.md`](../user/API.md)). Until
  #211, this keeps a TLS library and its own security advisories out of the program.
- **Optional second factor** (SPEC 5b) came only after the beta as a factor file with its own format
  version 2 (issues #39–#41, [V2_DRAFT.md](V2_DRAFT.md)). For unsigned file/directory encryption without a v4 feature, a single factorless slot uses v1;
  a factor file or multiple slots selects v2.

## Hybrid direction for the 0.2 line (#56)

New asymmetric encryption work must use maintained hybrid implementations, as required by
SPEC section 8a. The proposed first integration is the native age `mlkem768x25519`
recipient through the Rust `age` crate, tracked in #478. OpenPGP and hybrid TLS are separate
protocol profiles (#479 and #211); their algorithms and encodings are not interchangeable.

Standards checked on 2026-12-18:

- [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html) specifies hybrid key agreement
  for TLS 1.3, not a general stored-key or PQKeep file format.
- [HPKE-PQ revision 05](https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/05/) and
  [concrete hybrid KEMs revision 04](https://datatracker.ietf.org/doc/draft-irtf-cfrg-concrete-hybrid-kems/04/)
  remain Internet-Drafts. They must not be presented as final RFCs.
- [RFC 9980](https://www.rfc-editor.org/rfc/rfc9980.html) specifies PQC extensions to OpenPGP.
  Whether a suitable Sequoia release implements them is evaluated in #479.
- [age 0.13.0](https://github.com/str4d/rage/releases/tag/v0.13.0) provides `age::pq`.
  Provider availability does not establish an audit or PQKeep memory-hardening compliance.

Before #478 implementation, pin the exact age specification, provider and dependency revisions;
use the exact age HPKE profile (Go API: `MLKEM768X25519`; Rust age 0.13.0:
`XWingRejectNonContrib` from hpke 0.15.2 or compatible). The [Go HPKE documentation](https://pkg.go.dev/filippo.io/hpke#MLKEM768X25519) also calls
this KEM “X-Wing”; the name alone does not establish a different wire format. Verify vectors and
interoperability against the official Go age CLI. Review all secret
storage, workspaces, copies and destruction paths. Zeroization alone is not proof of locked memory.
Missing protection is a blocker, not permission for a weaker fallback.

Keep existing PQKeep v1–v4 files readable; introduce no reinterpretation of their authenticated
algorithm IDs and no automatic conversion or downgrade. Supporting age is a separate format profile,
not hybridization of existing `.pqkf` slots. A native hybrid `.pqkf` suite needs its own approved
format, key-encoding and migration design coordinated with #275/#276.

This section records the proposed implementation route. It does not approve provider integration,
new cryptographic constructions or changes to file formats. #56 can conclude after review and
acceptance of the decision; #478 retains the implementation and native Linux x86_64/aarch64 evidence.
