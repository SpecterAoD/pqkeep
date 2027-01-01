# Changelog

All notable changes to this project are documented here. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
versioning: [Semantic Versioning](https://semver.org/) (pre-1.0: formats and options may still change).
Published versions are summarised; the full text of each one is in its release and in the changelog at its tag.

## [Unreleased]

### Added
- **The hardening library `secretrun` runs on Windows** (x86_64, MSVC). Memory is locked there, but other programs of the same user
  and an administrator can read it, so the calling program must permit it explicitly
  ([comparison](crates/secretrun/README.md#windows)). PQKeep itself still refuses to build on Windows (#579). Library: `secretrun` 0.1.2.

### Documentation
- Installation has one page per platform: [Linux](docs/INSTALL.md), [Docker and Podman](docs/INSTALL_DOCKER.md) and
  [Windows](docs/INSTALL_WINDOWS.md), which is not supported yet (#579).
- The terms for Windows support are decided: explicit choice of the weaker protection, AppContainer, Windows 11 from 24H2 (#579).
- Users of an old Windows beta should close the console after every use: a pasted passphrase stays in its memory
  ([details](docs/INSTALL_WINDOWS.md#if-you-still-use-an-old-windows-beta), #579).

## [0.3.0-beta.4] – 2026-12-31

Libraries: `pqkeep-openpgp` 0.2.1; the others are unchanged.

### Security
- **Passphrase in the terminal buffer:** a typed passphrase stayed in the input buffer of the kernel while the terminal was open, and
  could be found in RAM after PQKeep was killed. The kernel now overwrites it when PQKeep reads it (#600). Reading that memory
  needs root or a memory dump. A typed input that fills the buffer of 4095 bytes is refused.

### Added
- **`pgp add-revocation -c CERT --revocation FILE -o NEW`** adds a revocation made by the key itself to its certificate and
  writes the result as a new file (#659). Library `pqkeep-openpgp`: `pgp_add_revocation`.

### Changed
- If the kernel or a container profile refuses `memfd_secret`, the error message says so. Before, it only advised raising the
  memlock limit, which does not help there (#635).

### Documentation
- What a forced end leaves in the kernel, and the kernel parameter `init_on_free=1` against it (#600).
- Docker and Podman: measured settings in [`docs/INSTALL.md`](docs/INSTALL.md#docker-and-podman) (#635).
- What makes attacks by root on a running program harder, and where that ends: [`docs/SYSTEM_HARDENING.md`](docs/SYSTEM_HARDENING.md) (#641).

## [0.3.0-beta.3] – 2026-12-31

Libraries: `secretrun` 0.1.1, `pqkeep-openpgp` 0.2.0 and `pqkeep` 0.2.0; `pqkeep-container` is unchanged.

### Added
- **OpenPGP keys of NIST level 5** (ML-DSA-87+Ed448, ML-KEM-1024+X448, RFC 9980): `pgp keygen --level 5`. Level 3 stays the
  default; all other commands accept both. New algorithm ID `PGP-MLDSA87ED448-MLKEM1024X448` in the key file, which older
  versions refuse (#501). Library `pqkeep-openpgp`: `PGP_HYBRID_LEVEL5`.
- **OpenPGP certificates expire:** `pgp export` sets an end two years from now, or earlier with `--valid-days DAYS`
  (1–730). A new export extends it, the fingerprint stays the same (#649).
- **`pgp revoke --reason compromised|superseded|retired`** writes a revocation certificate (RFC 9580, 10.1.2) for your own
  OpenPGP key (#650). Create one in advance and keep it safe: [PGP.md](docs/PGP.md#revoking-your-own-key).
  Library `pqkeep-openpgp`: `pgp_revoke`, `RevocationReason`.
- **Library `pqkeep` for crates.io:** `secretrun`, `pqkeep-container` and `pqkeep-openpgp` under one name.
- **`pgp decrypt --verify-with CERT`** checks the signature inside the message and writes the output only if it is a valid
  one of that certificate; otherwise exit code 7 (#619). A signature made for other recipients is refused.
  Library `pqkeep-openpgp`: `pgp_decrypt_verify_file`.
- **`pgp encrypt --sign-with KEY`** signs inside the encrypted message and names the recipients in the signature (#619).
  Library `pqkeep-openpgp`: `pgp_encrypt_sign_file`.

### Changed
- A revocation certificate used in place of a certificate is refused as revoked, no longer as unsupported or as an invalid
  signature. A revocation that the key did not make is ignored; it made the whole certificate unusable before (#650).
- `pgp decrypt` warns if the message contains a signature, because it is not verified (#619). Library `pqkeep-openpgp`
  (**incompatible**): `pgp_decrypt_file` returns `Decrypted`.
- Library `pqkeep-openpgp` (**incompatible**): `pgp_export` takes the validity in days and returns the end (#649).
- **`pgp verify` refuses a detached signature that names intended recipients** (exit code 7): by RFC 9580 it is only valid
  inside a message encrypted to one of them. New signatures mark their time and the recipients as critical, as the RFC
  recommends (#619).
- OpenPGP certificates mark creation time and key flags of their self-signatures as critical, as RFC 9580 recommends (#619).
  The fingerprint stays the same.
- OpenPGP signatures use the hedged variant of ML-DSA, as RFC 9980 (5.1.2) specifies: every signature mixes in fresh
  randomness. Before, they were deterministic, which FIPS 204 permits but does not prefer. Existing signatures stay valid.
- OpenPGP certificates and signatures are written without the CRC24 line, which RFC 9580 (6.1) forbids for version 6.
  Files that contain it are still read (#638).
- **`pgp verify` evaluates every signature in the file**, not only a single one: one valid signature of the certificate is
  enough, others (also classic ones) are ignored (#648). A file signed with a classic and a post-quantum key can now be
  verified. More than 16 signatures that name the certificate are refused.
- Marker, padding and unknown non-critical packets around other OpenPGP packets are ignored, as RFC 9580 requires, instead
  of refusing the file (#648). Library `pqkeep-openpgp` (**incompatible**): `pgp_filter::check_message_prefix` is replaced by
  `pgp_filter::message`.
- Data behind an encrypted message is always refused with exit code 1; for messages with partial lengths it was 3 (#648).
- New passphrases no longer need upper and lower case letters, digits and special characters, as NIST SP 800-63B demands.
  At least 16 characters and an estimated 128 bits stay mandatory (#638).
- rPGP 0.23.1: overwrites more copies of secret key data and skips padding packets without buffering them (#500).

### Security
- `secretrun::run` also clears the general registers, x87/MMX and the SVE predicates. Before, a value of the call could stay
  in them and reach normal memory later, for example when a signal arrived (#599).
- `secretrun::run` gives the thread a locked alternate signal stack for the duration of the call (#634). Before, a signal whose
  handler uses `SA_ONSTACK` left registers of the call on the program's alternate stack, where they were not wiped.
- `secretrun::run` called from a signal handler on the alternate stack: another signal with `SA_ONSTACK` during the call
  overwrote the stack of the first handler. PQKeep itself installs no signal handler (#634).

## [0.3.0-beta.2] – 2026-12-28

### Added
- **Libraries for crates.io:** `secretrun`, `pqkeep-container` and `pqkeep-openpgp`, each with its own README (#71).

### Fixed
- Every command that opens a key file now warns if other accounts can read it; the `pgp` commands did not (#336).
- A key file with an unknown version, algorithm or field is refused with a message that says so (#336).

### Security
- `pgp decrypt` reads messages in constant memory: all AEAD chunk sizes up to 4 MiB, any number of packets inside and
  any message size. Before, a small crafted message could end the process (abort, no output written), and an encrypted
  message inside another one was written out still encrypted; it is now refused (#618). Library: `pqkeep-openpgp` 0.1.1.
- **`age recipient` now asks for the passphrase** (**incompatible** for scripts: add `--passphrase-stdin` or
  `--passphrase-file`). Before, it printed the public key of the file unchecked: whoever could change the key file could
  replace it with their own and read what was encrypted for it afterwards. Private keys and existing files were not
  affected. If others could write to a key file, compare its recipient again (#336).

## [0.3.0-beta.1] – 2026-12-27

Keys and files of earlier versions cannot be opened.

### Removed
- **Built-in sandbox** (Landlock and seccomp, option `--no-sandbox`). This is **less protection**: PQKeep no
  longer confines an exploited bug. [INSTALL.md](docs/INSTALL.md#servers) has a tested systemd unit with similar
  limits; a call in a terminal has no replacement. Kernels before 6.12 now work if they offer `memfd_secret`.
- **Weekly preview builds.**
- **`CAP_IPC_LOCK` in the Debian package:** no special right and no maintainer script any more.
- **REST API** (`pqkeep serve`, feature `api`) with all network code.
- **Own file format** `.pqkf` (`encrypt`, `decrypt`, `check`, `list`).
- **Own signature format** `.pqsig` (`sign`, `verify`).
- **Own key kinds** ML-KEM, ML-DSA and AES-256 (`generate`, `export`).
- **Factor file** and key container version 2 (`factor`).
- **German documentation** except the README.
- **Option `--lang`** and the German help, messages and manual page (**incompatible**): scripts must drop the
  option, the output is always English.

### Added
- **OpenPGP with post-quantum hybrid** (#479): `pqkeep pgp keygen|export|encrypt|decrypt|sign|verify` with
  RFC 9980 (ML-DSA-65+Ed25519, ML-KEM-768+X25519). Keys live only in the PQKeep container; a fuzzed pre-filter
  refuses everything but RFC 9980 v6 packets. See [PGP.md](docs/PGP.md).
- **OpenPGP expiry and revocation** (#499): encryption refuses expired or revoked certificates and subkeys;
  `pgp verify` accepts a signature only if the key was valid when it was made, and never from a key revoked
  as compromised; `--strict` also requires the key to be valid now.
- **age with post-quantum hybrid** (#478): `pqkeep age keygen|import|recipient|encrypt|decrypt` for the recipient
  type `mlkem768x25519`. Identities live only in the PQKeep container; output only after the authenticated end.
  See [AGE.md](docs/AGE.md).
- **Option `--allow-without-secretmem`** (#480): permits merely locked memory, with a warning every time.
  Templates for limits.d and systemd are included; PQKeep never raises the limit itself.

### Changed
- **Secret stack and heap in `memfd_secret`** (#480): removed from the kernel's direct map, unreadable through
  `/proc/<pid>/mem` even for root. Its quota counts per user against `RLIMIT_MEMLOCK`, `CAP_IPC_LOCK` does not
  lift it; if it is missing or exhausted PQKeep stops. See [INSTALL.md](docs/INSTALL.md#locked-memory-memlock).
- **Secret buffers in `memfd_secret`** instead of `mlock`ed memory, like stack and heap: other processes and core dumps do
  not get them, a forked child has none and ends if it accesses one, and the kernel keeps hibernation off while one
  exists. Each buffer takes at least one page of the `RLIMIT_MEMLOCK` quota. Without `memfd_secret`, commands that only
  hold a passphrase now need `--allow-without-secretmem` too.
- **Library API for buffers** (**incompatible**): `SecretBytes` is now `SecretWorkspace<u8>`. `SecretBytes::new(Vec)`,
  `with_capacity`, `push_preallocated` and `SecretState` are gone; use `zeroed` or `from_slice`.
- **Argon2id runs on one thread** and new keys use `p` = 1 instead of the number of cores: the protection of
  secret memory ends at other threads. Creating and opening a key takes longer on machines with several cores.
  Keys with a higher `p` can still be opened.
- **AES-GCM without own patches:** the original crates `aes`, `aes-gcm`, `ghash` and `polyval`, run completely in `secretrun`.
- **ML-DSA without own patch:** the original crate `ml-dsa`, run completely in `secretrun`.
- **ML-KEM and SHA-3 without own patches:** the original crates `ml-kem`, `module-lattice`, `sha3`, `shake`, `keccak` and `sponge-cursor`, secrets only in `secretrun`.
- **HKDF and HMAC without own patches:** the original crates `hkdf` and `hmac`, run completely in `secretrun` (used by age and OpenPGP).
- **Argon2id without own patches** (**incompatible**): the original crates `argon2` and `blake2`, run completely in
  `secretrun`. Its working memory (256 MiB or 1 GiB) is now `memfd_secret` and counts against the memlock limit, which
  `CAP_IPC_LOCK` does not lift: **raise the limit before the first use**, also with the Debian package
  ([INSTALL.md](docs/INSTALL.md#locked-memory-memlock)). Creating and opening a key takes longer.
- **Base64 and JSON without own patches:** the original crates `base64ct` and `serde_json`; they see only public or encrypted data.
- **Library split:** the key container is the crate `crates/pqkeep-container`, age files are `crates/pqkeep-age`,
  OpenPGP is `crates/pqkeep-openpgp`, the program is `crates/pqkeep-cli`; the package `pqkeep` still offers their modules.
- **Library API for key algorithms:** `KeyAlgorithm` is a description instead of an enum, with `AGE_HYBRID` and
  `PGP_HYBRID` as its two values. Reading a key file takes the accepted algorithms, e.g. `KEY_ALGORITHMS`.
- **Library API for passphrases:** `assess` is a function and can fail, `StrongPassphrase` reports `CheckError`, and
  the key container accepts `StrongPassphrase` or, visibly, `UncheckedPassphrase`.
- **Global allocator** (#402): the library no longer installs `SecretAlloc`, the feature `secret-alloc` is gone.
  Programs using the library declare it themselves; without it operations fail with `Error::AllocatorMissing`.
  It can wrap another allocator: `SecretAlloc::system()` or `SecretAlloc::new(inner)`.
- **`run` returns numbers and arrays only as `Public(..)`:** a key returned as `[u8; 32]` was left on the normal stack; it
  no longer compiles. PQKeep itself returned only status codes, authentication tags and public keys.
- **`run` takes its input as an argument** (**incompatible**): `run(limits, input, f)`, and `f` can no longer capture
  variables. A key captured by value was left on the normal stack; now only references to `SecretBytes` and values marked
  `Public(..)` enter a call. The library functions of PQKeep take keys and passphrases as `&SecretBytes` instead of `&[u8]`.
- **Locked heap region reuses freed blocks** (#479): they are wiped on release, so large streams no longer
  exhaust the region.
- **License of the hardening library:** `crates/secretrun` is `MIT OR Apache-2.0`; everything else stays Apache-2.0.
  `deny.toml` also allows Zlib (zlib-rs via rPGP).
- **MSRV 1.89** (was 1.88), needed by rPGP 0.23.

### Fixed
- **Passphrase check** (#397): sequences right after a change of direction (`babcd`) are recognised.
- **Arguments and output of the CLI** (#508): an argument that is not UTF-8, a closed pipe or a full disk no
  longer aborts the program. File names need not be UTF-8; an output that cannot be written ends with exit code 1.
- **age encryption to a full disk:** a short write inside the header is continued and reported as `StorageFull`
  instead of an unspecific I/O error.
- **age and OpenPGP sources** (#397): encrypting and signing abort with `source_changed` if the source
  file changes while it is read, even at equal length.
- **Generated passphrase and key files** (#397): `pqkeep passphrase` writes directly to stdout instead of
  leaving a copy in an unlocked buffer, and reports a write error instead of panicking. Key files must be
  regular files (links are fine): a named pipe is refused instead of blocking forever, and so are process
  substitution and a piped `/dev/stdin`.
- **Usage errors no longer repeat typed values** (#147): a passphrase in the wrong place does not reach a log through the
  error message. The names of misspelled options are still shown.
- **Names and paths in the output:** characters that are invisible or change the writing direction, and control
  characters in paths, appear as `\u{…}` (in JSON as `\uXXXX`, same value). A key name could hide or reorder text.
- **Security, signal during the wipe:** `run` clears the vector registers before it leaves the secret stack. Before,
  also in 0.2.0-beta.1, a signal during the wipe could make the kernel save register contents, possibly key bytes, on
  the normal stack, unless its handler used `SA_ONSTACK`. PQKeep itself installs no signal handler.
- **Security, stack overflow:** 1 MiB below the secret stack is inaccessible instead of one page. Before, also in
  0.2.0-beta.1, a large frame in code without stack probes (C, assembly) could skip that page and write into other memory.
- **`run` in a destructor of a thread-local variable** works while the thread ends instead of ending the process.
- **Debian packages build again:** missing license texts of three dependencies are supplied per exact version.
- **Security, buffers from memory of a call:** dropping a `SecretBytes` made from a `Vec` inside `run` unlocked its pages
  while the call was still running, if `Limits::allow_mlock` was set and `memfd_secret` was missing (also in
  0.2.0-beta.1). Such buffers no longer exist. PQKeep itself made none.
- **Known limits now documented:** a process that may attach can make PQKeep write the key out; memory that does not come
  from the Rust allocator is not covered by `run`; values marked `Public` lie in ordinary memory
  and are not wiped; a signal during the passphrase input leaves the terminal without echo.

## [0.2.0-beta.1] – 2026-12-18

- **Linux only:** Windows support and the desktop front ends are gone; every target other than Linux
  x86_64/aarch64 refuses to build ([ADR](docs/ADR_LINUX_SERVER_FIRST.md)).
- **Security:** cleanup removes only leftovers proven to be the user's own (#465); consent is asked before
  secret work on targets others could read (#460).
- Exit code 6 is reserved.

## [0.1.0-beta.9] – 2026-12-11

- **Security, GHSA-6j9f-7455-2j72** (affected: up to beta.7): file races in directories other accounts may
  write to (#338).
- **Security:** serde_json 1.0.157 (RUSTSEC-2026-0649, RUSTSEC-2026-0650); fail closed if secret memory cannot
  be locked and excluded from dumps (#411).

`v0.1.0-beta.8` was tagged but not released.

## [0.1.0-beta.7] – 2026-11-29

- **Security, GHSA-9vh5-2vch-2r68:** also fixed on Windows.

## [0.1.0-beta.6] – 2026-11-28

- **Security, GHSA-9vh5-2vch-2r68** (fixed on Linux): in a directory other users may write to, the temporary
  output of a decryption could be swapped.

`v0.1.0-beta.5` was tagged but not released.

## [0.1.0-beta.4] – 2026-11-26

- **Security:** locking secret memory is mandatory, without an unlocked fallback (#148); a release is verified
  completely before a draft is created (#186).

## [0.1.0-beta.3] – 2026-11-19

- **Security:** a web page could lock the local user out of the REST API (#253).

## [0.1.0-beta.2] – 2026-11-12

Second public beta.

## [0.1.0-beta.1] – 2026-11-07

First public beta.

[0.3.0-beta.4]: https://github.com/SpecterAoD/pqkeep/releases/tag/v0.3.0-beta.4
[0.3.0-beta.3]: https://github.com/SpecterAoD/pqkeep/releases/tag/v0.3.0-beta.3
[0.3.0-beta.2]: https://github.com/SpecterAoD/pqkeep/releases/tag/v0.3.0-beta.2
[0.3.0-beta.1]: https://github.com/SpecterAoD/pqkeep/releases/tag/v0.3.0-beta.1
[0.2.0-beta.1]: https://github.com/SpecterAoD/pqkeep/releases/tag/v0.2.0-beta.1
[0.1.0-beta.9]: https://github.com/SpecterAoD/pqkeep/releases/tag/v0.1.0-beta.9
[0.1.0-beta.7]: https://github.com/SpecterAoD/pqkeep/releases/tag/v0.1.0-beta.7
[0.1.0-beta.6]: https://github.com/SpecterAoD/pqkeep/releases/tag/v0.1.0-beta.6
[0.1.0-beta.4]: https://github.com/SpecterAoD/pqkeep/releases/tag/v0.1.0-beta.4
[0.1.0-beta.3]: https://github.com/SpecterAoD/pqkeep/releases/tag/v0.1.0-beta.3
[0.1.0-beta.2]: https://github.com/SpecterAoD/pqkeep/releases/tag/v0.1.0-beta.2
[0.1.0-beta.1]: https://github.com/SpecterAoD/pqkeep/releases/tag/v0.1.0-beta.1
