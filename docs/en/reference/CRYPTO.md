# Cryptography

PQKeep defines no encryption or signature format of its own. Files are encrypted with age or OpenPGP,
both with hybrid schemes (classical + post-quantum). Only the protection of the key file is PQKeep's own
([FORMAT.md](FORMAT.md)).

## Algorithms

| Purpose | Algorithm | Implementation |
|---|---|---|
| age encryption | recipient type `mlkem768x25519` (ML-KEM-768 + X25519) | `age` 0.13, module `age::pq` |
| OpenPGP encryption | ML-KEM-768 + X25519 (RFC 9980) | rPGP (`pgp`) 0.23 |
| OpenPGP signatures | ML-DSA-65 + Ed25519 (RFC 9980) | rPGP (`pgp`) 0.23 |
| Protecting private keys | AES-256-GCM | `aes-gcm` 0.11 |
| Key derivation | Argon2id (RFC 9106), version 0x13, multi-core | `argon2` 0.6 |
| Key ID | SHA3-256 of the public key | `sha3` 0.12 |
| Randomness | OS CSPRNG only | `getrandom` 0.4 |
| Erasing secrets | `Zeroize`/`ZeroizeOnDrop` | `zeroize` 1.9 |

Several providers are narrowly patched copies of the RustCrypto originals (memory hardening;
algorithms, constants and output bytes unchanged). Sources and changes:
[`vendor/README.md`](../../../vendor/README.md). OpenPGP input passes our own filter first, which
accepts only the packets and algorithms listed above ([PGP.md](../user/PGP.md)).

## Why these crates

- **RustCrypto:** pure Rust implementations from one project with shared base types; private keys are
  `ZeroizeOnDrop` and `Debug` prints no secrets. Licences MIT/Apache-2.0.
- **age and rPGP** implement published formats with hybrid recipients and are tested against other
  implementations (Go age, Sequoia).
- **MSRV 1.89** because rPGP 0.23 requires it.

Advisories of all dependencies are checked by `cargo deny` in CI and weekly.

## Storing private keys

- age: 32-byte X-Wing seed; OpenPGP: 160 bytes of RFC 9980 key material. Expanded keys are re-derived
  on load.
- Protection (`crypto::protect`): Argon2id(passphrase, 32-byte salt) → AES-256-GCM key, 96-bit nonce.
  Salt, key and nonce are fresh for **every** encryption.
- Authenticated as AAD: domain tag `PQKeep/protect/v1`, algorithm ID, m/t/p, salt and the metadata
  (length prefixes, fixed order). The nonce is bound by GCM.
- Wrong passphrase and tampering are deliberately indistinguishable (`Error::Decrypt`).

## Argon2id parameters

| | m (memory) | t | p |
|---|---|---|---|
| Profile `standard` | 256 MiB | 3 | 1 |
| Profile `hardened` | 1 GiB | 4 | 1 |
| accepted (creating and reading) | 64 MiB … 1 GiB | 3 … 10 | 1 … 16 |

Argon2id runs on the calling thread only, whatever `p` is. Keys with a higher `p` can still be opened.

Parameters that are too weak are rejected on reading as well (downgrade protection); values that are
too high prevent resource exhaustion through manipulated headers. The check happens **before** the
derivation.

## Tests

Round trips, tampering with every single byte, truncated data, wrong passphrase, KDF limits,
uniqueness of nonces over 10,000 runs, zeroize, and interoperability with Go age and Sequoia.
Known-answer tests ([`crates/pqkeep-container/tests/kat/`](../../../crates/pqkeep-container/tests/kat/README.md), `crates/pqkeep-container/src/crypto/*_tests.rs`):

| What | Source |
|---|---|
| Argon2id internal | RFC 9106, section 5.3 |
| Argon2id public (`derive()`) | C reference implementation (argon2-cffi), our minimum parameters |
| Argon2id with locked workspace | libargon2 |
| AES-256-GCM with locked workspace | Python `cryptography` |
| SHA3/SHAKE, BLAKE2b with locked workspace | Python `hashlib` |

Why two Argon2id tests: the RFC vector uses 32 KiB, which is below our minimum, so it runs against the
core internally without the limit check. The reference vector exercises the real public path. A round
trip alone would not notice an accidentally wrong variant, because encrypting and decrypting make the
same mistake; a mutation test confirmed this.

## Limitations

- **Not FIPS 140 validated, not externally audited.** The algorithms correspond to FIPS 203/204, but
  the implementations are not certified.
- **Zeroize is "best effort":** the compiler may create copies (registers, stack, moves). Memory pages
  holding secrets are locked and core dumps are disabled; details and limits in
  [`MEMORY_HARDENING.md`](MEMORY_HARDENING.md).
- **Randomness failures:** encapsulation inside a provider may abort the process if the operating system
  provides no randomness. On supported systems this is practically ruled out.
- **Timing:** the crates aim at constant time; this is not guaranteed for the target hardware.
