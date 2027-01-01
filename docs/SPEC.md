# MASTER PROJECT SPECIFICATION v3.11: PQKeep

> Working instruction for Claude Code. This specification is binding. In case of contradictions or gaps: do not guess, ask briefly.

> Change v3.11 (2027-01-01, decision SpecterAoD, #579): the hardening library `secretrun` also supports Windows on x86_64 (section 8a rule 1). All other crates and the program still refuse to build there. Nothing changes on Linux.
>
> Change v3.10 (2026-12-31, decision SpecterAoD, #579): section 8a rule 3 names the explicit choice of weaker protection, which exists on Linux since v2.28 and is decided for Windows ([ADR amendment](ADR_LINUX_SERVER_FIRST.md#amendment-2026-12-31)). An AppContainer is planned there. Nothing changes on Linux, which stays the only supported platform.
>
> Change v3.9 (2026-12-30, decision SpecterAoD): Windows may return before 1.0, after the open Linux work ([ADR amendment](ADR_LINUX_SERVER_FIRST.md#amendment-2026-12-30), [roadmap](ROADMAP.md#platforms)). No rule is changed; Linux stays the only supported platform.
>
> Change v3.8 (2026-12-29, #501): OpenPGP keys of NIST level 5 (ML-DSA-87+Ed448, ML-KEM-1024+X448) as an explicit choice; level 3 stays the default (section 3.4). The key container gets one more algorithm ID (section 4); its format is unchanged.
>
> Change v3.7 (2026-12-28, decision SpecterAoD): new library crate `pqkeep` for crates.io, which only re-exports the three published crates; the program package is called `pqkeep-cli` (section 6).
>
> Change v3.6 (2026-12-27, decision SpecterAoD): `secretrun`, `pqkeep-container` and `pqkeep-openpgp` are published on crates.io before the external review and say so; `pqkeep-age` and `pqkeep` are not (section 6).
>
> Change v3.5 (2026-12-24): algorithms, parameters and test vectors moved here from a separate document (section 3.4); five crates (section 6); `secretrun` stays in this repository for now and is published on crates.io later. No rule is changed.
>
> Change v3.4 (2026-12-24, decision SpecterAoD): the built-in sandbox (Landlock, seccomp) is removed. This gives up a protection on purpose: an exploited bug in a parser is no longer confined by PQKeep itself. It is a one-time exception to section 8a rule 2; memory protection and process hardening are unchanged.
>
> Change v3.3 (2026-12-24, [ADR](ADR_FOCUSED_CORE.md)): Argon2id runs on one thread; new keys use `p` = 1 (section 3.2). The container format and the reading limits are unchanged.
>
> Change v3.2 (2026-12-23): text for removed features deleted; the specification describes the focused core only. The rules in sections 3.1, 8 and 8a are not weakened.
>
> Change v3.0 (2026-12-23, decision SpecterAoD, [ADR](ADR_FOCUSED_CORE.md)): **focused core** – scope in section 1, one container format version (section 4), licence of the hardening library (section 5c), target structure (section 6), English only except for the README.
>
> Change v2.28 (2026-12-21, decision SpecterAoD, #480): secret stack and heap scope use `memfd_secret`; without it or its quota (`RLIMIT_MEMLOCK` per user) the operation fails. The only weaker mode, merely locked memory, needs the explicit option `--allow-without-secretmem` and warns every time (a deliberate, never automatic exception to "no weaker fallback" in section 8a). PQKeep never raises the limit; it ships templates for limits.d and systemd.
>
> Change v2.26 (2026-12-17, decision SpecterAoD, [ADR](ADR_LINUX_SERVER_FIRST.md)): **Linux server first** – Linux x86_64/aarch64 only, every other target refuses to build; hybrid schemes are mandatory for new work; proven implementations instead of own inventions.

## 0. Way of working (applies to every step)

1. **Plan before code:** Before each step first present a short plan (files, crates, test strategy) and wait for approval.
2. **One step at a time:** A step is done only when `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings` and `cargo test` are green. Then summarise and wait for approval again.
3. **Research before choosing a crate:** Check current versions, maintenance status and known advisories of the crates (docs.rs, RustSec). Do not add crates from memory; freeze versions in `Cargo.lock`.
4. **Honesty:** Where a requirement can only be met partially (e.g. `zeroize`), document it openly, do not gloss over it.
5. **Commits:** Small commits, separated by topic, per step.

## 1. Project goal & architecture principles

Memory hardening for secrets on Linux servers, in pure Rust, and tools built on it. The scope is five parts, each its own crate (section 6):

1. **Hardening library** (`secretrun`, the main part): run a call in locked memory that is wiped afterwards. It complements existing crypto crates and does not replace them.
2. **Key container:** passphrase-protected key files (`*.key.json`), only for age and OpenPGP keys.
3. **age:** encryption to hybrid recipients.
4. **OpenPGP:** hybrid encryption and signatures (RFC 9580, RFC 9980).
5. **CLI:** a small command line for the parts above.

- **No backdoors, minimal attack surface:** Strict input validation (length, character set, format). No telemetry, **no network connections**.
- **Modular file limits:**
  - Production files: at most **300 lines** (physical lines incl. comments and blank lines).
  - Single functions: at most **50 lines**.
  - Test files: at most **400 lines**, one test topic per file.
  - If a file grows too large, split it into submodules (e.g. `crypto/kdf.rs`, `crypto/aead.rs`). A CI script checks all limits automatically and fails the build on violations.
- **Tests always in separate files:** No `#[cfg(test)] mod tests { ... }` with content in production files. Tests of the public API live in `crates/*/tests/`. Tests of internal functions live in their own file next to the module (e.g. `crates/pqkeep-container/src/crypto/kdf_tests.rs`), included only via `#[cfg(test)] mod kdf_tests;` (one line). The CI script checks that production files contain no test functions (`#[test]`).
- **Language:** English only – documents, code comments, issues, pull requests and commits. Only the README is also kept in German (`README.de.md`, changed together with `README.md`).
- **Architecture:** Dependencies point downwards only: CLI → age/OpenPGP/container → hardening library. The hardening library knows no algorithms and no file formats. No duplicated crypto logic. A GUI is **not** part of this project.
- **Term:** "Passkey" in this specification means a **passphrase** (the user's secret), not WebAuthn/FIDO2 passkeys. Use `passphrase` consistently in code and docs to avoid confusion.

## 2. Threat model (short, recorded in `docs/THREAT_MODEL.md`)

- **Protection goal:** Confidentiality and integrity of stored private keys if the container file is lost or stolen (offline attacker).
- **In scope:** Brute force against the passphrase, manipulated container files, faulty/malicious input, resource exhaustion through manipulated files.
- **Out of scope:** Compromised host (malware with memory access, keyloggers), hardware-level side channels. This is stated explicitly in the docs.

## 3. Security & performance requirements

### 3.1 Memory safety
- `forbid(unsafe_code)` in every crate except `secretrun`, which holds all `unsafe` of our own ([UNSAFE.md](../crates/secretrun/UNSAFE.md)).
- Secrets (private keys, seeds, derived keys, passphrase) are processed inside `secretrun`'s protected region and kept in `SecretBytes` or `SecretWorkspace`; `Zeroizing` only inside that region. The secret types implement **no** `Debug`, `Display`, `Clone` or `Serialize` with plaintext output.
- No logging of secrets. Authentication tags are only compared inside the cryptography crates (in constant time there); no own tag comparison.
- Documentation note: zeroisation is "best effort" (copies by the compiler, swap, core dumps). Secret memory pages including Argon2 must be fully locked or the operation fails. Document core-dump/compiler/OS limits separately.
- This requirement alone is not proof of a complete implementation; the state per boundary is in
  [MEMORY_HARDENING.md](MEMORY_HARDENING.md#data-flow).

### 3.2 Cryptography

- **Hybrid only:** asymmetric keys are hybrid, in the kinds defined by age (`mlkem768x25519`) and OpenPGP (RFC 9980: ML-DSA-65+Ed25519 with ML-KEM-768+X25519 by default, ML-DSA-87+Ed448 with ML-KEM-1024+X448 only as an explicit choice). There are no own key kinds and no own signature or file encryption formats.
- **Private keys** are stored as a compact **seed** and re-derived on loading.
- **Provider state:** lock fixed provider state and workspaces before private data enters them, borrow inputs and outputs, wipe completely before unlock and free. Unmodified crates handle private data only inside `secretrun::run`. Compiler, register and OS limits are stated explicitly.
- **Container encryption:** AES-256-GCM, 96-bit nonce random from the OS CSPRNG, **new salt and new key per encryption**. Header and metadata are authenticated as **AAD**.
- **Key derivation:** Argon2id.
  - Computed on the calling thread only (no `parallel` feature), because the protection of secret memory ends at other threads. New keys use `p` = 1; more lanes would only help an attacker.
  - **Important:** `m`, `t`, `p` and salt (≥ 16 bytes) are stored in the container header so that decryption works on different hardware.
  - Lower bounds when creating (e.g. m ≥ 64 MiB, t ≥ 3), upper bounds when reading foreign containers (e.g. m ≤ 1 GiB, t ≤ 10, p ≤ 16) to prevent DoS via manipulated headers.
  - Predefined profiles (e.g. `standard`, `hardened`), values defined centrally in the code.
- **Randomness:** OS CSPRNG only. No `thread_rng` substitute, no own generators.
- **Crypto crates:** Preferably maintained, pure Rust implementations (e.g. RustCrypto `aes-gcm`, `argon2`, `zeroize`; `age`; rPGP). Justify the choice. Note in the docs: the crates are not FIPS 140 validated.

### 3.3 Passphrase security

The check, the generator and the word lists belong to the CLI. The container crate takes a passphrase in locked memory and does not check its strength; the name of that call must say so. The CLI always checks when a key file is created or its passphrase is changed.

- **Required:** at least 16 characters (Unicode characters count, not bytes). No mixture of character types is demanded (SP 800-63B).
- **Additionally:** rejection of repetitions/sequences (`aaaa…`, `1234…`), a small built-in blocklist check of common patterns, estimated entropy with a minimum of **≥ 128 bits** (since v2.9; selectable up to 256 bits via `--min-bits`) and feedback on **why** it was rejected.
- **Generator:** Cryptographically secure, **without modulo bias** (rejection sampling), 32 characters by default (≈ 210 bits), at least 24 characters (≥ 128 bits even without confusable characters). Optional: word list variant (Diceware, ≥ 6 words). Entropy is computed and shown as `log2(alphabet size) * length`.
- Input never via command-line arguments or environment variables, only via hidden prompts, stdin or a protected passphrase file.

### 3.4 Algorithms, parameters and test vectors

| Purpose | Algorithm | Implementation |
|---|---|---|
| age encryption | recipient type `mlkem768x25519` (ML-KEM-768 + X25519) | `age` 0.13, module `age::pq` |
| OpenPGP encryption | ML-KEM-768 + X25519; by choice ML-KEM-1024 + X448 (RFC 9980) | rPGP (`pgp`) 0.23 |
| OpenPGP signatures | ML-DSA-65 (hedged) + Ed25519; by choice ML-DSA-87 (hedged) + Ed448, always with SHA3-512 (RFC 9980) | `ml-dsa` 0.1, `ed25519-dalek` 3, `ed448-goldilocks` 0.14 (pre-release, the version rPGP pins); packets: rPGP (`pgp`) 0.23 |
| Protecting private keys | AES-256-GCM | `aes-gcm` 0.11 |
| Key derivation | Argon2id (RFC 9106), version 0x13, one thread | `argon2` 0.6 |
| Key ID | SHA3-256 of the public key | `sha3` 0.12 |
| Randomness | OS CSPRNG only | `getrandom` 0.4 |
| Erasing secrets | `Zeroize`/`ZeroizeOnDrop` | `zeroize` 1.9 |

The providers are the original crates; only `age` and `age-core` are patched ([`vendor/README.md`](../vendor/README.md)).
OpenPGP input passes our own filter first, which
accepts only the packets and algorithms listed above ([PGP.md](PGP.md)).

age and rPGP implement published formats with hybrid recipients and are tested against other implementations (Go age,
Sequoia). RustCrypto provides pure Rust implementations whose private keys wipe themselves and whose `Debug` prints no
secrets. The minimum Rust version 1.89 comes from rPGP 0.23.

**Argon2id**

| | m (memory) | t | p |
|---|---|---|---|
| Profile `standard` | 256 MiB | 3 | 1 |
| Profile `hardened` | 1 GiB | 4 | 1 |
| accepted (creating and reading) | 64 MiB … 1 GiB | 3 … 10 | 1 … 16 |

A key with a higher `p` can still be opened; it is computed on one thread as well. The limits are checked **before** the
derivation: values that are too weak are a downgrade, values that are too high exhaust resources.

**Known-answer tests** ([`crates/pqkeep-container/tests/kat/`](../crates/pqkeep-container/tests/kat/README.md),
`crates/pqkeep-container/src/crypto/*_tests.rs`):

| What | Source |
|---|---|
| Argon2id internal | RFC 9106, section 5.3 |
| Argon2id public (`derive()`) | C reference implementation (argon2-cffi), our minimum parameters |
| Argon2id, 76 parameter sets; profile `hardened` | libargon2 |
| AES-256-GCM | Python `cryptography` |
| SHA3-256 | Python `hashlib` |
| Key file, format version 1 | own Python program after KEY_CONTAINER.md (libargon2, `cryptography`) |

The RFC vector uses 32 KiB, below our minimum, and therefore runs against the core without the limit check; the
reference vector covers the public path. A round trip alone would not notice a wrong variant, because encrypting and
decrypting make the same mistake.

**Limits**

- Not FIPS 140 validated and not externally audited. The algorithms follow FIPS 203/204, the implementations are not
  certified.
- Encapsulation inside a provider may abort the process if the operating system provides no randomness.
- The crates aim at constant time; this is not guaranteed for the target hardware.

## 4. Container format

Exactly one format version, version 1. `algorithm` accepts only the hybrid key kind of age and the two of OpenPGP. All header data stays bound as AAD. Any change to the format needs maintainer approval.

- JSON with a **version field** (`format_version`) and a magic/type field. Binary data Base64 (standard alphabet, strictly validated).
- Plaintext metadata (authenticated as AAD): name, organisation, company, department, account type, algorithm ID, creation time (UTC), key ID (fingerprint, e.g. SHA3-256 of the public key), KDF parameters, salt, nonce.
- Encrypted part: private key (or seed). Public key in plaintext.
- Note in the docs: metadata is **not encrypted** (mind personal data).
- Parser: strict length and character set limits, `deny_unknown_fields`, maximum file size, no panics on bad input.
- No paths in the container. Files are written **atomically** (temporary file, then rename) with permissions `0600`.

## 4b. Key file passphrase changes (#109)

- `rekey FILE --out PATH`; hidden old/new/confirmation input or three bounded stdin lines. The command rejects the ambiguous `--passphrase-file`.
- Key material, ID, public key, creation time, metadata and format stay unchanged; salt and nonce are fresh. The KDF parameters stay the same by default, explicit changes cannot reduce any component.
- Existing unrelated outputs and backups are never replaced; in place only confirmed with `--force` and a new exact encrypted `--backup` first. Strict no-replace publication needs hard links.
- Trusted directories and a single writer are assumed; no atomic compare-and-swap, automatic restore, secure deletion or revocation of old copies. Parent directory sync is best effort, no guarantee for OS crash or power loss. See [KEYS.md](KEYS.md#rekey).

## 5. Automation & CI/CD (GitHub Actions)

- Triggers: every push and pull request, Linux only (`ubuntu-latest`, `ubuntu-22.04`), Rust stable (+ MSRV job).
- Required jobs: `cargo fmt --check`, `cargo clippy -D warnings`, `cargo test --locked`, line limit check (max. 300), `cargo audit` or `cargo deny` (advisories, licences, banned crates).
- Workflow hardening: `permissions: contents: read`, actions pinned to commit SHAs, Dependabot for Cargo and Actions, no `pull_request_target`.
- **No secrets** in the repository or in workflows. Tests generate all passphrases and keys dynamically at runtime (generator, temporary directories via `tempfile`). Negative tests may use deliberately weak sample values as test data, but never real or reused secrets. Published test vectors (KAT) and fuzz seeds are the only fixed keys allowed, marked as such (section 8a rule 10).
- Additional checks: secret scanning with push protection (GitHub) and `gitleaks` in CI; test check "no `#[test]` in `src/` except `*_tests.rs`".
- Release and signing: see section 5a.

## 5a. Release signing & supply chain (required for releases **and** betas)

All published artefacts (release, beta, release candidate) must be signed and verifiable. Betas go through the **same** process, only with tag `vX.Y.Z-beta.N` and marked as "pre-release".

- **Trigger:** Only a **signed Git tag** (`v*`) starts the release workflow. Tags are signed locally (SSH or GPG signature). The workflow aborts if the tag signature cannot be verified.
- **Protection of the main branch:** Ruleset on `main`: pull requests only, required status checks, **signed commits required**, linear history, no force pushes, no deletion, `CODEOWNERS`. As long as there is only one maintainer, **0 required reviews** (otherwise the maintainer blocks themselves); third-party contributions are reviewed before merging.
- **Build provenance:** `actions/attest-build-provenance` (GitHub Artifact Attestations, SLSA provenance) for every artefact.
- **Keyless signature:** Additionally `cosign sign-blob` (Sigstore, OIDC identity of the workflow). This needs **no** stored private keys, matching the rule "no secrets in the repo".
- **Checksums:** `SHA256SUMS` for all artefacts, itself signed and attached as a release asset.
- **SBOM:** Create a CycloneDX or SPDX SBOM (e.g. `cargo-cyclonedx`), attach it to the release and attest it.
- **Hardening of the release job:** Own job with GitHub environment `release` (required reviewer), permissions only there: `contents: write`, `id-token: write`, `attestations: write`. All other jobs: `contents: read`. Actions pinned to commit SHAs.
- **Reproducibility:** `cargo build --release --locked`, `--remap-path-prefix`, fixed `SOURCE_DATE_EPOCH`; archives with fixed order and fixed timestamps. Goal: identical hash on repetition (as far as possible, document deviations). Linux build on Ubuntu 22.04 (glibc 2.35) for broad compatibility.
- **Publication:** Build → sign/stage → complete verification → separately approved release **draft** (#186). Reverify against the expected repository, workflow, ref and commit before drafting; only the draft job receives release write permission. Publication stays manual ([RELEASE.md](RELEASE.md)).
- **Verification instructions** (in the README): `gh attestation verify <file> --repo <owner>/<repo>`, `cosign verify-blob ...`, `sha256sum -c SHA256SUMS`.
- **Tests:** Dry run of the release workflow with a beta tag; a verification job downloads the created artefacts and checks attestation, signature and checksum automatically.

## 5b. Further security measures

- **Passphrase normalisation:** Unicode **NFKC** before derivation, otherwise the same passphrase could lead to different keys on different systems.
- **Downgrade protection:** Containers with another `format_version` or KDF parameters outside the limits are rejected.
- **Check file permissions on loading:** A warning for `group/world`-readable containers.
- **No clipboard, no history:** Passphrases are never copied to the clipboard automatically, never passed as an argument (shell history) and not shown in the terminal (exception: generator, only on explicit request).
- **Core dumps and swap:** Secret pages must be locked (`memfd_secret` for secret stack, heap and buffers), with no unlocked fallback. Linux CLI startup sets and verifies a zero core dump limit and non-dumpable status before processing. Library callers own their process policy.
- **Compiler/linker hardening:** `overflow-checks = true` also in release, `lto`, `codegen-units = 1`, `strip`, `panic = "abort"` (release only; destructors do not run on panic). PIE, full RELRO (`-z relro -z now`), NX stack. A CI job checks these properties on the built release binary (`scripts/check_binary.py`).
- **Supply chain:** `cargo deny` with allowlists for licences and sources, plus a weekly scheduled advisory run (`.github/workflows/audit.yml`), as few dependencies as possible, optionally `cargo vet`, OpenSSF Scorecard workflow, Dependabot, 2FA for all maintainers.
- **Fuzzing:** `cargo-fuzz` for the key file parser, the OpenPGP filter, the passphrase check and `secretrun::run`, regularly via a scheduled workflow.
- **Backup and rotation:** Docs on backing up containers, key rotation and expiry. Note: secure deletion on SSDs is unreliable, therefore encryption instead of deletion as the protection principle.
- **No own sandbox:** PQKeep does not restrict its own file, network or system call access. For servers the documentation ships a tested systemd unit with such limits ([INSTALL.md](INSTALL.md#servers)); a direct call in a terminal has none. For Windows an AppContainer is decided but not built ([ADR](ADR_LINUX_SERVER_FIRST.md#amendment-2026-12-31)).
- **Least privilege:** the CLI needs no root rights and warns when started with them. Process hardening is the first call at startup.

## 5c. Licence & open-source purity

- **Licence (fixed):** **Apache License 2.0** for everything except the hardening library `crates/secretrun`, which is **`MIT OR Apache-2.0`** (files `LICENSE-MIT` and `LICENSE-APACHE` there; its dependencies must be compatible with both). Apache-2.0 (OSI-approved, contains a patent clause, suitable for cryptography). File `LICENSE` (full text) and `NOTICE` in the repo root, `license = "Apache-2.0"` in `Cargo.toml`. All dependencies must be compatible with Apache-2.0 (allowlist in `deny.toml`, e.g. Apache-2.0, MIT, BSD-2/3-Clause, ISC, Unicode-3.0; GPL/AGPL dependencies are excluded).
- **Exception (approved 2026-11-07):** The EFF word lists (data, not software) are licensed under **CC BY 4.0** (not an OSI licence). They are shipped as data files under `crates/pqkeep-cli/data/wordlists/` with attribution in `NOTICE`. All other word lists are under OSI licences (MIT, BSD-3-Clause). Lists with "non-commercial" clauses (e.g. CC BY-NC) remain excluded.
- **No proprietary code:** Neither in own code nor in dependencies, vendor directories, binary blobs or embedded resources. No precompiled binaries in the repo. **Exception (v2.13):** own documentation images below `docs/images/` (PNG, JPEG, WebP, at most 500 KB per file), licensed like the project.
- **Automatic check:** `cargo deny` with a licence allowlist (only OSI-approved, compatible licences), ban on unknown registries/Git sources and check for crates without a licence. Additionally a check that no binary files are committed (except the images below `docs/images/`, whose extension, size and file signature are checked).
- **Contributions:** `CONTRIBUTING.md` stating that submitted code is under the licence of the part it goes into and must not contain proprietary code.
- **Documentation:** Licence and code signing notice in the bilingual README.

## 6. Target structure

| Crate | Content | May depend on |
|---|---|---|
| `secretrun` | locked and wiped stack and heap, locked buffers, allocator; the only crate with own `unsafe` code | – |
| `pqkeep-container` | key file format version 1, Argon2id, AES-256-GCM | `secretrun` |
| `pqkeep-age` | age with hybrid recipients | `secretrun`, `pqkeep-container` |
| `pqkeep-openpgp` | OpenPGP with hybrid keys | `secretrun`, `pqkeep-container` |
| `pqkeep` | the published crates above under one name; no code of its own | `secretrun`, `pqkeep-container`, `pqkeep-openpgp` |
| `pqkeep-cli` | commands, files, process hardening, passphrase check and generator | all except `pqkeep` |

`scripts/check_crates.py` enforces this in CI. `secretrun`, `pqkeep-container`, `pqkeep-openpgp` and `pqkeep` are published on crates.io; they stay in this repository. A published crate builds without patched dependencies, and its README is understandable without PQKeep and says that there was no external review yet. `pqkeep-age` is not published, because crates.io would replace the patched `age` with the original, and `pqkeep-cli` depends on it.

## 8. Definition of Done (per step)

- [ ] Plan presented and approved
- [ ] Production files ≤ 300 lines, functions ≤ 50, test files ≤ 400; tests only in separate files
- [ ] Docs and comments in English; `README.md` and `README.de.md` changed together
- [ ] `fmt`, `clippy -D warnings`, `cargo test --locked` green on Linux (x86_64; aarch64 in CI)
- [ ] No hard-coded secrets, no `unwrap()`/`expect()` in production code
- [ ] Negative and boundary tests present, not only the success case
- [ ] Rules of section 8a met: supported platforms only (Linux); proven building blocks, no weakened protection; fail-closed; handles after checks
- [ ] Every finding handled in this step is settled per section 8a rule 5 (reproducing test, disproving evidence, or the stated reason why no test is possible); every code fix is shown red → green per rule 6 (documentation-only fixes: commit and reason); changed protection code has mutation results without surviving mutants (`mutants.yml`, results in #425)
- [ ] External review of the latest commit; every review thread answered with evidence per section 8a rule 8; threads resolved only as that rule allows; no open P0/P1/major finding without an issue and maintainer approval
- [ ] Every new or changed protection claim is in the evidence matrix with its test
- [ ] Short summary: what was built, what was tested, known limitations

## 8a. Engineering rules for security (since v2.25)

Background: the full review #405 (2026-12) found protection gaps in paths considered solved, Linux/Windows differences, review findings left unanswered for weeks, findings rated by reading code instead of testing, and tests that pass on measurement errors. These rules apply to every change.

1. **Supported platforms.** Linux x86_64 and aarch64 only (needs `memfd_secret`, enabled by default since kernel 6.5 – without it private work is refused – and glibc ≥ 2.35; e.g. Debian 13+, Ubuntu 24.04 or Linux Mint 22). The only exception is the hardening library `secretrun`: it also builds for Windows on x86_64 with MSVC, where it works only if the caller permits the weaker memory (#579). Every other target – Windows for all other crates, macOS, BSD, 32-bit, Android, iOS, … – is not supported and refuses to build (`compile_error!` in the library, the binary and the platform crate). Enforced and tested by `tests/test_unsupported_os.py` and `tests/test_unsupported_arch.py` in CI. See the [ADR](ADR_LINUX_SERVER_FIRST.md).
2. **Proven building blocks, maximum hardening.** New cryptography and transport use proven implementations (age, OpenSSL, OpenPGP, rustls) instead of own constructions; hybrid schemes (classical + ML-KEM) are mandatory, and so is TLS 1.3 with hybrid key exchange should transport ever be resumed. Hardening aims for the maximum Linux offers with proven mechanisms; a change that weakens existing protection is not merged.
3. **Fail-closed.** The protection path has no "best effort". Every result of a protection call (memory locking, dump/fork advice, ACLs, process hardening) is checked; if it fails, the sensitive operation does not run. A weaker fallback is not allowed. Weaker protection exists only as an explicit choice of the user with a warning every time: `--allow-without-secretmem` on Linux and, once PQKeep supports Windows, the choice described in the [ADR](ADR_LINUX_SERVER_FIRST.md#amendment-2026-12-31).
4. **Handles instead of paths.** After a check (identity, owner, type), reading, writing, publishing and deleting go through the checked handle or descriptor. Cleanup never removes an object it has not proven to be its own.
5. **Findings are confirmed by tests, not by reading.** A review finding counts as *confirmed* only when a test reproduces it and fails on Linux (x86_64, and aarch64 where relevant); otherwise it is *unconfirmed*, never "real" or "false" by assertion. *False* needs evidence as well (a test or a precise code proof). Where no test is possible (pure documentation), this is stated with reason.
6. **Code fixes are proven red → green.** A code fix is accepted only if the reproducing test fails before the change and passes after it. A documentation-only fix is settled with the commit and the reason why no test is possible (rules 5 and 8).
7. **Tests must be able to fail.** A measurement error fails the test. Every residue or protection check has a positive control. The search pattern exists only in inverted form and never as a plain copy; plain bytes are allowed only in the object under test (locked) and in deliberate positive controls, which use a different value or run separately from the measurement they could distort. Protection code must be covered by mutation testing (`cargo-mutants`); a surviving mutant in protection code is a finding. Vendor patches must keep the upstream test suites building and passing. Both run in the CI (`mutants.yml`, `scripts/vendor_age_tests.py`); protection code without mutation results counts as *unverified* in the evidence matrix.
8. **Review.** No merge without an external review of the latest commit. If the reviewer is unavailable, the merge waits. Every review thread is answered with evidence: for a fixed finding the test and the commit; for a handed-over finding the issue number; for a false finding the disproving test or the precise code proof (rule 5); for a documentation-only finding the commit and the reason why no test is possible. The maintainer resolves threads. The author may do so only if the fix is proven (rules 5 and 6), the thread is answered and the external review of the latest commit no longer reports the finding; unclear or disputed threads stay open for the maintainer. "Pre-existing" is accepted only with an issue number. Existing issues are checked before a new one is opened.
9. **Evidence matrix.** The authoritative evidence matrix consists of `claim` and `finding` cases in `docs/attack-matrix.json`; `docs/EVIDENCE.md` is its generated view (#405). Each protection claim in documentation, closed issues and advisories needs a test that fails if the claim is false and recorded can-fail evidence. Only `covered` is *verified*; all other claims are *unverified* and are not presented as fact. A contradiction between documentation and code is a bug (#414).
10. **Terms.** "Functions ≤ 50" means 50 code lines without comments and blank lines (Clippy `too_many_lines`). "Test keys at runtime" applies to every test; exceptions are published test vectors (KAT) and fuzz seeds, marked as such. Deliberately weak or wrong inputs of negative tests (section 5) and byte patterns that protect nothing are no test keys. In Rust tests, `scripts/check_test_secrets.py` (runs in the CI) reports fixed passphrases and keys that it recognizes and that have no marker with a reason (`// test-secret: KIND: reason`); its limits are described in the script.
