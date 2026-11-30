# MASTER PROJECT SPECIFICATION v2.23: PQKeep (Core, CLI & API)

> R7/R8 work in progress (#147, joint PR #355): verified sender identities use
> fallible locked ownership. Rust API: `SignedBy::key_id()` replaces the public
> Vec field, `try_duplicate()` replaces `Clone`; `Report` no longer implements `Clone`.
> CLI/JSON/format contracts remain unchanged. Partial remediation only; final
> process/helper and other metadata acceptance remains open. See
> [confidential sender identity](security/CONFIDENTIAL_SENDER_IDENTITY.md).

> R8 report record: prelock counts, arithmetic scratch and skip/sender presence
> together before population. `Report::empty()`/`with_counts()` are fallible;
> replace fields with `files()`/`directories()`/`bytes()`/`skipped()`/`signer()`;
> no `Default`. Prepare the report before producer output; lock refusal is an error.
> Ordinary CLI/JSON/transport buffers remain open. [Evidence and migration](security/PROTECTED_REPORT_VALIDATION.md).

> R8 listing JSON: prelock actual borrow cursor, number/escape/output state before
> private population; no ordinary Summary/Value/Serialize records in this success
> caller. Convert the source lossily directly into protected storage. Other
> CLI/API paths remain open; [scope and acceptance](security/PROTECTED_LIST_OUTPUT_VALIDATION.md).

> R8 original name: prelock retained top-level directory name and presence
> together before archive access; remove ordinary Option<String> retention.
> Target/temp/cleanup owners remain open; [evidence and limits](security/PROTECTED_ORIGINAL_NAME_VALIDATION.md).

> R8 listing owner: prelock collection/report presence and cumulative path-byte
> budget plus arithmetic scratch before source access. Fallible `Listing::empty()`/
> `from_parts()` and explicit `entries()`/`report()` borrows replace public fields;
> [migration and pending acceptance](security/PROTECTED_LISTING_VALIDATION.md).

> R8 listing text: use the same prelocked cursor/encoder and direct number encoding;
> replace private debug expansion arrays with public build Unicode ranges and a
> prelocked actual character iterator/hex scratch. Preserve existing text bytes;
> [evidence and native acceptance](security/PROTECTED_LIST_TEXT_VALIDATION.md).

> R8 follow-up in PR355: hidden signing-key construction, encoding and verification
> use prelocked workspaces including identity-derived matrices and SHAKE128 scratch,
> without ordinary Signature/cache copies in these paths. Implemented in the joint draft;
> final joint native acceptance remains pending. See
> [validation scope and limits](security/HIDDEN_SIGNATURE_VALIDATION.md).

> R8 framing in PR355: encode private trailer/signature-message bytes directly
> into prelocked SecretBytes; lock retained STREAM/holdback counters before plaintext
> ingress and wipe before release. Rust API `format_v4::trailer` now returns
> `Result<SecretBytes>`; propagate with `?` and borrow bytes through `expose()`.
> Wire format unchanged; reports/transport and other R7/R8 paths remain open.
> [Scope and API migration](security/CONFIDENTIAL_FRAMING_VALIDATION.md).

> R8 lock registry in PR355: separate control/node arenas locked before address/
> reference ingress; growth between locked targets, wipe before unlock. No ordinary
> BTree records or recursive secret-lock bootstrap. Preserve root forbid; remove
> two unsafe Send/Sync impls. Narrow reviewed read-only Windows test observer is
> separate from production features. Final acceptance remains pending.
> [Registry contract and validation scope](security/LOCK_REGISTRY_VALIDATION.md).

> **Language note:** This English version is the authoritative one (version 2.23). The German
> version [`SPEC.md`](SPEC.md) is a translation and may lag behind; if they contradict each other,
> the English version applies. Outstanding translation updates are tracked as issues (label
> `needs translation`).
>
> **Sprachhinweis:** Diese englische Fassung (Version 2.23) ist maßgeblich. [`SPEC.md`](SPEC.md) ist
> die Übersetzung und kann zeitlich nachhinken; bei Widersprüchen gilt die englische Fassung.
> Offene Übersetzungen werden als Issues geführt (Label `needs translation`).

> Change v2.19 (2026-11-22, owner-authorized autonomous security fix through main): mandatory secret locking including KDF/HKDF workspaces; fail on unavailable locks, bounded input, wipe before release. Format/derivation bytes unchanged. See [LOCKED_SECRETS.md](security/LOCKED_SECRETS.md).

> Change v2.20 (2026-11-24, approved by SpecterAoD): new planned update **U5 privacy and metadata** (section 9) – random outer file names, padding, anonymous recipients (optional exception to D1), hidden sender, encrypted timestamps and extended attributes; all optional and configurable, off by default; section 4a amended accordingly (#315, #316, #123).

> Change v2.21 (2026-11-25, instructed by SpecterAoD: #315/#316 through merge): **format draft v4** ([V4_DRAFT.md](V4_DRAFT.md)) for padding, anonymous recipients (**D1 exception only on request, D1 stays the default**), hidden sender and stream mode (#83) – one version scheme with option bits, content type "stream", trailer inside the encrypted stream, key commitment in every v4 file; draft only, implementation in separate PRs before #98 (#316, #83).

> Change v2.23 (2026-11-27, decision SpecterAoD): the level **"privacy high"** covers all U5 options from #316 – random name, padding, hidden sender when signing and, for ML-KEM-1024 recipients, also the **experimental anonymous recipients** (#340); every use warns, deselectable with `--no-anonymous-recipients` or via a question in menu and context menu (default: keep); other key kinds: notice, recipient IDs stay visible.

> Change v2.22 (2026-11-26, approved by SpecterAoD): locking stays mandatory; because the usual `ulimit -l` (8 MiB) is too small for the Argon2id workspace (256 MiB–1 GiB), the **Debian package grants only `/usr/bin/pqkeep` `CAP_IPC_LOCK`** (permitted only, made effective at startup; postinst, `libcap2-bin`); the program itself still raises neither limits nor privileges and reports a too small budget clearly with a remedy (#325, `docs/INSTALL.md`).

> Change v2.1 (2026-11-06, approved by SpecterAoD): file and folder encryption (section 4a, step 3a).
> Change v2.2 (2026-11-06, approved by SpecterAoD): memory hardening (step 2a), build hardening (`panic = "abort"`, checks for PIE/RELRO/NX and ASLR/DEP/CFG), weekly audit, sandboxing (step 5a), root warning (step 4), timing equalisation for `/v1/validate` (step 5).
> Change v2.3 (2026-11-07, approved by SpecterAoD): planned updates after the first beta (section 9): signatures, multiple recipients, setup wizard, context menu.
> Change v2.4 (2026-11-07, approved by SpecterAoD): word lists for the passphrase check (step 2b), exception from 5c for the EFF word lists (CC BY 4.0).
> Change v2.5 (2026-11-07, approved by SpecterAoD): renamed from "PQC KeyForge" to **PQKeep** (crate, library and binary `pqkeep`, repository `SpecterAoD/pqkeep`) because of a name conflict with the card game "KeyForge". Format identifiers `PQKEEP-KEY`/`PQKEEP-PUB`, domain separation `PQKeep/…`, token prefix `pqk1_`; extension `.pqkf` and `PQKFENC` stay. Before the first release, therefore without compatibility with files of the old name.
> Change v2.6 (2026-11-07, approved by SpecterAoD): step 6 aligned with the implementation – `main` protected by a ruleset without required review (one maintainer; checks via required status checks), official SignPath wording, Linux release build on Ubuntu 22.04, release first as a draft, SignPath action only after approval, gitleaks as a verified binary instead of an action.
> Change v2.7 (2026-11-08, approved by SpecterAoD): U1-1 refined – signature format `.pqsig` v1 (`docs/SIGNATURE_FORMAT.md`): ML-DSA-87 only, SHA3-512 and file size, context string `PQKeep/sig/v1`, a fixed binary encoding is signed instead of JSON, file name not signed, timestamp is a claim of the signer.
> Change v2.8 (2026-11-08, approved by SpecterAoD with the merge of PR #79): format draft v2 for U0 and U2 together (`docs/V2_DRAFT.md`, not implemented at the time): second factor as a factor file with exactly 32 random bytes (Argon2id secret), multiple recipients as an access list (at most one passphrase slot + up to 64 ML-KEM recipients), v2 only when needed; decisions D1–D4 (recipient IDs visible, passphrase and recipients combinable, v2 only when needed, factor file with too open permissions rejected) confirmed on 2026-11-09; TPM/FIDO2 moved out (#89), numbers reserved.
> Change v2.9 (2026-11-09, approved by SpecterAoD): minimum strength of new passphrases raised from 80 to **128 bits** (≥ 64 bits even under an idealised Grover attack without Argon2 protection), selectable up to 256 bits (`--min-bits`); generator 32 characters by default, at least 24; short form `pqkeep passphrase <length>`. Existing files stay readable (check only on creation).
> Change v2.10 (2026-11-09, approved by SpecterAoD): guided flows in the CLI (create key, sign, verify) – in the menu or when `generate`/`sign`/`verify` are called in a terminal without required input; never without a terminal or with `--batch`. They only ask, show the corresponding commands and start them as separate processes with the full sandbox (no second logic, no secrets in the flow process).
> Change v2.11 (2026-11-10, approved by SpecterAoD with the plan for #92): context menu also for Thunar (Xfce) via the shared file `~/.config/Thunar/uca.xml` – only own blocks with fixed identifiers, foreign actions stay byte for byte, strict structure check without an XML crate, backup before writing, checksum per block (manifest version 2).
> Change v2.12 (2026-11-15, approved by SpecterAoD with the "community and structure" project plan): English translation `docs/SPEC.en.md`, maintained together; external contributions may be English only, the German version follows (`CONTRIBUTING.md`).
> Change v2.13 (2026-11-16, approved by SpecterAoD): exception from 5c for documentation images below `docs/images/` (PNG, JPEG, WebP, at most 500 KB per file, signature matching the extension; checked by `scripts/check_limits.sh`).
> Change v2.14 (2026-11-20, approved by SpecterAoD): weekly preview builds (section 5, #269) – the same build as releases, published only as an unsigned GitHub pre-release, marked as a preview in the program; betas and releases stay unchanged.

> Change v2.15 (2026-11-21, owner-authorized plan for #109): opt-in key file rekey; preserve identity/format/factor, new output by default, confirmed replacement with an exact encrypted backup, no KDF reduction. See `docs/REKEY.md`.

> Working instruction for Claude Code. This specification is binding. In case of contradictions or gaps: do not guess, ask briefly.

> Change v2.16 (2026-11-21, owner authorization to complete PR #281): new previews use keyless Sigstore, build/SBOM attestations and verification before publication; no SignPath or release environment, no change to existing previews.

> Change v2.17 (2026-11-21, owner-approved #117 plan): authenticated archive listing without extraction; separate JSON schema and bounded metadata only after full verification. Existing formats/JSON commands unchanged.

> Change v2.18 (2026-11-21, approved by SpecterAoD with the order for #44): optional sender signature inside `.pqkf` (U1) as format **v3** – ML-DSA-87 signature over header and ciphertext at the end of the file, the sender's public key and a key commitment in the header, verified before any output, `--sign-with`/`--signer`; unsigned files stay v1/v2 byte for byte (`docs/V3_SIGNED.md`).

## 0. Way of working (applies to every step)

1. **Plan before code:** Before each step first present a short plan (files, crates, test strategy) and wait for approval.
2. **One step at a time:** A step is done only when `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings` and `cargo test` are green. Then summarise and wait for approval again.
3. **Research before choosing a crate:** Check current versions, maintenance status and known advisories of the crates (docs.rs, RustSec). Do not add crates from memory; freeze versions in `Cargo.lock`.
4. **Honesty:** Where a requirement can only be met partially (e.g. `zeroize`), document it openly, do not gloss over it.
5. **Commits:** Small commits, separated by topic, per step.

## 1. Project goal & architecture principles

Highly secure, memory-safe, cross-platform application (Windows & Linux) in pure Rust for **generating, storing and managing** post-quantum keys (ML-KEM, ML-DSA) and symmetric keys (AES-256).

- **No backdoors, minimal attack surface:** Strict input validation (length, character set, format). No telemetry, **no outgoing network connections**. The API only accepts incoming connections.
- **Modular file limits (adapted):** Bilingual comments use many lines, therefore:
  - Production files: at most **300 lines** (physical lines incl. comments and blank lines).
  - Single functions: at most **50 lines**.
  - Test files: at most **400 lines**, one test topic per file.
  - If a file grows too large, split it into submodules (e.g. `crypto/kem.rs`, `crypto/dsa.rs`, `crypto/kdf.rs`, `crypto/aead.rs`). A CI script checks all limits automatically and fails the build on violations.
- **Tests always in separate files:** No `#[cfg(test)] mod tests { ... }` with content in production files. Tests of the public API live in `tests/*.rs`. Tests of internal functions live in their own file next to the module (e.g. `src/crypto/kdf_tests.rs`), included only via `#[cfg(test)] mod kdf_tests;` (one line). The CI script checks that production files contain no test functions (`#[test]`).
- **Bilingualism:** Documentation, READMEs, doc comments and inline comments in German **and** English. Format: `// DE: ...` followed by `// EN: ...`. Error messages for end users (CLI) bilingual or selectable via `--lang de|en`. (External contributions may be English only; see `CONTRIBUTING.md`.)
- **Architecture:** Library (`lib.rs`) as the core, on top of it a binary (`main.rs`) with CLI and API server. CLI and API use only the core API, no duplicated crypto logic.
- **Focus:** First core, then CLI, then API. A GUI is explicitly **not** part of this project (non-goal).
- **Term:** "Passkey" in this specification means a **passphrase** (the user's secret), not WebAuthn/FIDO2 passkeys. Use `passphrase` consistently in code and docs to avoid confusion.

## 2. Threat model (short, recorded in `docs/THREAT_MODEL.md`)

- **Protection goal:** Confidentiality and integrity of stored private keys if the container file is lost or stolen (offline attacker).
- **In scope:** Brute force against the passphrase, manipulated container files, faulty/malicious input (CLI and API), resource exhaustion (DoS) via the API.
- **Out of scope:** Compromised host (malware with memory access, keyloggers), hardware-level side channels. This is stated explicitly in the docs.

## 3. Security & performance requirements

### 3.1 Memory safety
- `#![forbid(unsafe_code)]` in the project. If unavoidable for platform functions (e.g. memory locking): isolated in a single, commented module with justification.
- Secrets (private keys, seeds, derived keys, passphrase) in `Zeroizing<...>` or types with `ZeroizeOnDrop` / `secrecy`. These types implement **no** `Debug`, `Display`, `Clone` or `Serialize` with plaintext output.
- No logging of secrets or request bodies. Secrets/tags compared in constant time (`subtle`).
- Documentation note: zeroisation is "best effort" (copies by the compiler, swap, core dumps). Secret memory pages including Argon2/HKDF must be fully locked or the operation fails. Document core-dump/compiler/OS limits separately.
- Audit status #147 (2026-11-23): this requirement is not proof of complete implementation.
  The [secret-lifetime audit](security/SECRET_LIFETIME_AUDIT.md) records open I/O/AEAD/rekey/
  signature/HTTP/token copies and platform limits with remediation proposals; the audit PR
  changes no production memory path.

### 3.2 Cryptography

EN: R6 (#147): prelock fixed provider state/workspaces and nested private payloads
before private population, borrow inputs/outputs and wipe completely before
unlock/free. All existing ML-KEM/DSA parameter sets, SHA3/SHAKE/HMAC/HKDF, AES/GCM,
Argon2 including every parallel lane and actual private Unicode/Base64 paths are
mapped in the [acceptance matrix](security/PROVIDER_LIFETIME_VALIDATION.md).
Preserve algorithms, parameters, worker counts and wire bytes; ordinary private
provider APIs are never a resource fallback. Final exact signed-head native CI and
verified rollback are required. Register/compiler/OS limits are explicit; R7/R8 stay separate.

- **Key exchange:** ML-KEM (FIPS 203), default **ML-KEM-768**, selectable ML-KEM-512/1024.
- **Signatures:** ML-DSA (FIPS 204), default **ML-DSA-65**, selectable ML-DSA-44/87.
- **Private keys** preferably stored as a compact **seed** and re-derived on loading (if the crate supports it), otherwise as an expanded key.
- **Symmetric keys:** Generation of AES-256 keys (32 bytes) from the OS CSPRNG (`getrandom`/`OsRng`).
- **Container encryption:** AES-256-GCM, 96-bit nonce random from the OS CSPRNG, **new salt and new key per encryption**. Header and metadata are authenticated as **AAD**.
- **Key derivation:** Argon2id.
  - Parallelism `p` = available CPU cores (`available_parallelism`, capped, e.g. at most 8).
  - **Important:** `m`, `t`, `p` and salt (≥ 16 bytes) are stored in the container header so that decryption works on different hardware.
  - Lower bounds when creating (e.g. m ≥ 64 MiB, t ≥ 3), upper bounds when reading foreign containers (e.g. m ≤ 1 GiB, t ≤ 10, p ≤ 16) to prevent DoS via manipulated headers.
  - Predefined profiles (e.g. `standard`, `hardened`), values defined centrally in the code.
- **Randomness:** OS CSPRNG only. No `thread_rng` substitute, no own generators.
- **Crypto crates:** Preferably maintained, pure Rust implementations (e.g. RustCrypto `ml-kem`, `ml-dsa`, `aes-gcm`, `argon2`, `zeroize`; alternatively `libcrux`). Justify the choice. Note in the docs: the crates are not FIPS 140 validated.

### 3.3 Passphrase security
- **Required:** at least 16 characters (Unicode characters count, not bytes), upper and lower case letters, digits, special characters.
- **Additionally:** rejection of repetitions/sequences (`aaaa…`, `1234…`), a small built-in blocklist check of common patterns, estimated entropy with a minimum of **≥ 128 bits** (since v2.9; selectable up to 256 bits via `--min-bits`) and feedback on **why** it was rejected.
- **Generator:** Cryptographically secure, **without modulo bias** (rejection sampling), guarantees all character classes, 32 characters by default (≈ 210 bits), at least 24 characters (≥ 128 bits even without confusable characters). Optional: word list variant (Diceware, ≥ 6 words). Entropy is computed and shown as `log2(alphabet size) * length`.
- Input never via command-line arguments or environment variables, only via hidden prompts, stdin or (API) request body.

## 4. Container format (basis for step 3)

- JSON with a **version field** (`format_version`) and a magic/type field. Binary data Base64 (standard alphabet, strictly validated).
- Plaintext metadata (authenticated as AAD): name, organisation, company, department, account type, algorithm ID, creation time (UTC), key ID (fingerprint, e.g. SHA3-256 of the public key), KDF parameters, salt, nonce.
- Encrypted part: private key (or seed). Public key in plaintext.
- Note in the docs: metadata is **not encrypted** (mind personal data).
- Parser: strict length and character set limits, `deny_unknown_fields`, maximum file size, no panics on bad input.
- No paths in the container. Files are written **atomically** (temporary file, then rename), Linux permissions `0600`, on Windows stored in the user profile.

## 4a. File and folder encryption (basis for step 3a)

- **Purpose:** Encrypt and decrypt arbitrary single files and complete folders (recursively) in a quantum-safe way. Part of the core library (`src/files/`, crypto building blocks in `src/crypto/`), used by the CLI. **Not** offered via the REST API (attack surface and DoS risk from large uploads).
- **Key modes:**
  - *Passphrase:* Argon2id (section 3.2, parameters in the header) derives the key that wraps the file key.
  - *Recipient:* ML-KEM (default ML-KEM-768) with a person's public key; shared secret → HKDF-SHA3-256 (context: header) → key that wraps the file key. Initially exactly **one** recipient.
- **File key:** A new random 256-bit key (OS CSPRNG) per encryption, wrapped with AES-256-GCM.
- **Content:** Streaming AEAD following the STREAM construction with AES-256-GCM, chunk size 64 KiB, nonce = random prefix ‖ chunk counter ‖ last-chunk flag. Detects flipping, reordering, removing, truncating and appending chunks. Constant memory use regardless of file size.
- **Header:** magic, `format_version`, mode, KDF parameters and salt or KEM ciphertext, wrapped file key, nonce prefix, chunk size. The whole header is bound as AAD to every chunk. Strict limits when reading (section 4 applies accordingly, downgrade protection).
- **Content checksum:** SHA3-256 of the plaintext (per file for folders) is carried **inside** the encrypted part and checked after decryption (end-to-end check against read/write errors). It is never stored in plaintext because it would allow conclusions about the content.
- **Folders:** A folder becomes **one** encrypted archive (own minimal format: type, relative path, size, content, checksum). File names, count and structure stay hidden. The `tar` crate is not used (history of extraction vulnerabilities).
- **Decryption:** Output first to temporary files, released (renamed) only after full authentication and checksum verification; no partial output on errors. Existing targets are never overwritten.
- **Path safety when extracting:** Rejection of `..`, absolute paths, drive letters/UNC, control characters, Windows reserved names and overly long paths; limits for entries and nesting depth. Symlinks, devices and pipes are not followed when encrypting (skipped and reported) and never created when extracting. In recipient mode anyone with the public key can create valid files; the parser must therefore also safely reject malicious, correctly encrypted archives.
- **Not preserved (default):** timestamps, owners, permissions (content and structure only); timestamps and extended attributes optionally encrypted in the future (U5), never owners or setuid/setgid. Decrypted files get restrictive permissions (Linux `0600`/folders `0700`).
- **Originals:** are not deleted; secure deletion is unreliable on SSDs (section 5b).
- **Planned extensions (later updates):** mirror mode (folder structure preserved, each file encrypted separately), multiple recipients per file, optional ML-DSA signature of the sender.
- **Documentation:** `docs/FILE_FORMAT.md` (DE/EN), addition to `docs/THREAT_MODEL.md` (visible metadata: approximate size; attacks via manipulated archives).

## 4b. Key file passphrase changes (#109)

- Opt-in `rekey FILE --out PATH`; hidden old/new/confirmation input or three bounded stdin lines.
  Existing commands retain their interfaces; the new command rejects ambiguous `--passphrase-file`.
- Preserve material, ID, public key, creation time, metadata, format and factor. Fresh salt/nonce;
  default KDF exact, explicit core changes cannot reduce any m/t/p component. No format migration.
- Existing unrelated outputs/backups never replaced; in-place only confirmed with `--force` and a
  new exact encrypted `--backup` first. Strict no-replace publication needs hard links.
- Trusted directories/single writer; no atomic CAS, automatic restore, secure deletion or old-copy
  revocation. Parent sync best effort, no OS-crash/power-loss guarantee. See [REKEY.md](REKEY.md)
  and [security/REKEY_DESIGN.md](security/REKEY_DESIGN.md) for platform limits and test invariants.


## 4c. Authenticated archive listing (#117)

- Opt-in `list FILE.pqkf`, one source, existing decrypt passphrase/key/factor access methods.
- Private checked scan shared with check, existing v1/v2 parsers/path rules, no extraction.
- Verify checksums, paths/conflicts and archive/STREAM end before returning/printing metadata.
- Listing-only caps: 10,000 entries and 16 MiB UTF-8 path bytes; no temp spool/truncation/fallback.
  Payload is streamed; bounded metadata/bookkeeping require additional memory, not constant total RAM.
- Only list deliberately reveals confidential archive paths: JSON `pqkeep-list/1`, existing
  `pqkeep-json/1` unchanged. Early failures use listing schema; output failures exit nonzero.
- Integrity is not sender identity; no GUI, IPC/progress/resume API or format changes.
  [Usage](LIST.md), [boundaries/test cases](security/LIST_DESIGN.md); general API remains #98.

## 5. Automation & CI/CD (GitHub Actions)

- Triggers: every push and pull request, matrix `ubuntu-latest` and `windows-latest`, Rust stable (+ MSRV job).
- Required jobs: `cargo fmt --check`, `cargo clippy -D warnings`, `cargo test --locked`, line limit check (max. 300), `cargo audit` or `cargo deny` (advisories, licences, banned crates).
- Workflow hardening: `permissions: contents: read`, actions pinned to commit SHAs, Dependabot for Cargo and Actions, no `pull_request_target`.
- **No secrets** in the repository or in workflows. Tests generate all passphrases and keys dynamically at runtime (generator, temporary directories via `tempfile`). Negative tests may use deliberately weak sample values as test data, but never real or reused secrets.
- Additional checks: secret scanning with push protection (GitHub) and `gitleaks` in CI; test check "no `#[test]` in `src/` except `*_tests.rs`".
- Release and signing: see section 5a.
- Preview builds (weekly, `preview.yml`, #269): the same build as for releases (`build.yml`), published as a Sigstore-signed GitHub pre-release with build/SBOM attestations (never "Latest", the last four are kept); marked in the program (`+preview.` in `--version`, banner, window titles). Betas and releases stay unchanged; details in `docs/RELEASE.md`.

## 5a. Release signing & supply chain (required for releases **and** betas)

All published artefacts (release, beta, release candidate) must be signed and verifiable. Betas go through the **same** process, only with tag `vX.Y.Z-beta.N` and marked as "pre-release".

- **Trigger:** Only a **signed Git tag** (`v*`) starts the release workflow. Tags are signed locally (SSH or GPG signature). The workflow aborts if the tag signature cannot be verified.
- **Protection of the main branch:** Ruleset on `main`: pull requests only, required status checks, **signed commits required**, linear history, no force pushes, no deletion, `CODEOWNERS`. As long as there is only one maintainer, **0 required reviews** (otherwise the maintainer blocks themselves); third-party contributions are reviewed before merging.
- **Build provenance:** `actions/attest-build-provenance` (GitHub Artifact Attestations, SLSA provenance) for every artefact, Linux and Windows.
- **Keyless signature:** Additionally `cosign sign-blob` (Sigstore, OIDC identity of the workflow). This needs **no** stored private keys, matching the rule "no secrets in the repo".
- **Checksums:** `SHA256SUMS` for all artefacts, itself signed and attached as a release asset.
- **SBOM:** Create a CycloneDX or SPDX SBOM (e.g. `cargo-cyclonedx`), attach it to the release and attest it.
- **Windows binary:** Additionally an Authenticode signature against SmartScreen warnings via the **SignPath Foundation** (free for open source). Azure Artifact Signing (paid) is only the fallback. Credentials (SignPath API token) only as a GitHub environment secret, never in the repo.
  - **Requirements (must remain fulfilled permanently):** public repository, OSI-approved licence (section 5c), **no proprietary code** in the project, multi-factor authentication for all team members on GitHub and SignPath, sign only own binaries, build exclusively via GitHub Actions from the public repository (origin verification).
  - **Required notice** (after approval) in README and release notes, official wording: "Free code signing provided by [SignPath.io](https://about.signpath.io), certificate by [SignPath Foundation](https://signpath.org)" and the "Code signing policy" page with team roles and privacy statement (`CODE_SIGNING_POLICY.md`).
  - **Until approval:** The place for the signature (before packaging) is reserved in the workflow; the SignPath action is only added after approval because it needs SignPath's project data. Without it, Windows artefacts are published unsigned but still protected by attestation, Sigstore and checksum. The README then points out the SmartScreen warning.
- **Hardening of the release job:** Own job with GitHub environment `release` (required reviewer), permissions only there: `contents: write`, `id-token: write`, `attestations: write`. All other jobs: `contents: read`. Actions pinned to commit SHAs.
- **Reproducibility:** `cargo build --release --locked`, `--remap-path-prefix`, fixed `SOURCE_DATE_EPOCH`; archives with fixed order and fixed timestamps. Goal: identical hash on repetition (as far as possible, document deviations). Linux build on Ubuntu 22.04 (glibc 2.35) for broad compatibility.
- **Publication:** Build → sign/stage → complete verification → separately approved release **draft** (#186). Reverify against the expected repository, workflow, ref and commit before drafting; only the draft job receives release write permission. Publication stays manual (`docs/RELEASE.md`).
- **Verification instructions** (bilingual in the README): `gh attestation verify <file> --repo <owner>/<repo>`, `cosign verify-blob ...`, `sha256sum -c SHA256SUMS`, checking the Authenticode signature on Windows.
- **Tests:** Dry run of the release workflow with a beta tag; a verification job downloads the created artefacts and checks attestation, signature and checksum automatically.

## 5c. Licence & open-source purity

- **Licence (fixed):** **Apache License 2.0** (OSI-approved, contains a patent clause, suitable for cryptography). File `LICENSE` (full text) and `NOTICE` in the repo root, `license = "Apache-2.0"` in `Cargo.toml`. All dependencies must be compatible with Apache-2.0 (allowlist in `deny.toml`, e.g. Apache-2.0, MIT, BSD-2/3-Clause, ISC, Unicode-3.0; GPL/AGPL dependencies are excluded).
- **Exception (approved 2026-11-07):** The EFF word lists (data, not software) are licensed under **CC BY 4.0** (not an OSI licence). They are shipped as data files under `data/wordlists/` with attribution in `NOTICE`. All other word lists are under OSI licences (MIT, BSD-3-Clause). Lists with "non-commercial" clauses (e.g. CC BY-NC) remain excluded.
- **No proprietary code:** Neither in own code nor in dependencies, vendor directories, binary blobs or embedded resources. No precompiled binaries in the repo. **Exception (v2.13):** own documentation images below `docs/images/` (PNG, JPEG, WebP, at most 500 KB per file), licensed like the project.
- **Automatic check:** `cargo deny` with a licence allowlist (only OSI-approved, compatible licences), ban on unknown registries/Git sources and check for crates without a licence. Additionally a check that no binary files are committed (except the images below `docs/images/`, whose extension, size and file signature are checked).
- **Contributions:** `CONTRIBUTING.md` (DE/EN) stating that submitted code is under the same licence and must not contain proprietary code.
- **Documentation:** Licence and code signing notice in the bilingual README.

## 5b. Further security measures

- **Passphrase normalisation:** Unicode **NFKC** before derivation, otherwise the same passphrase could lead to different keys on Windows and Linux.
- **Optional second factor:** Include a keyfile or "pepper" (separate file) in the derivation in addition to the passphrase.
  - Factor file (32 random bytes) as Argon2id secret, see [V2_DRAFT.md](V2_DRAFT.md); implemented in the core, on the command line (`pqkeep factor`, `--factor-file`) and in menu, guided flow and context menu, v1 unchanged.
- **Downgrade protection:** Containers with too old a `format_version` or too weak KDF parameters are rejected or opened only with an explicit warning/confirmation.
- **Check file permissions on loading:** On Linux a warning for `group/world`-readable containers. On Windows storage in the user profile with a restricted ACL.
- **No clipboard, no history:** Passphrases are never copied to the clipboard automatically, never passed as an argument (shell history) and not shown in the terminal (exception: generator, only on explicit request).
- **Core dumps and swap:** Disable core dumps for the process and lock memory pages holding secrets (`mlock`/`VirtualLock`), in isolated documented modules. Memory locking is mandatory (no fallback); document process/OS/compiler limits separately.
- **Compiler/linker hardening:** `overflow-checks = true` also in release, `lto`, `codegen-units = 1`, `strip`, `panic = "abort"` (release only; destructors do not run on panic – acceptable because core dumps are disabled). Linux: PIE, full RELRO (`-z relro -z now`), NX stack. Windows: ASLR (high entropy), DEP, Control Flow Guard. A CI job checks these properties on the built release binary (`scripts/check_binary.py`).
- **Supply chain:** `cargo deny` with allowlists for licences and sources, plus a weekly scheduled advisory run (`.github/workflows/audit.yml`), as few dependencies as possible, optionally `cargo vet`, OpenSSF Scorecard workflow, Dependabot, 2FA for all maintainers.
- **Fuzzing:** `cargo-fuzz` for container parsers and API input, regularly via a scheduled workflow.
- **API additionally:** Optional TLS (rustls) with modern cipher suites, token stored only as a hash, lockout after repeated failed attempts, security headers, no CORS by default.
- **Backup and rotation:** Docs on backing up containers, key rotation and expiry. Note: secure deletion on SSDs is unreliable, therefore encryption instead of deletion as the protection principle.
- **Optionally evaluate:** Hybrid schemes (e.g. X25519 + ML-KEM) for the transition period, with the decision documented.

## 6. Directory structure (proposal)

```
pqkeep/
├─ Cargo.toml / Cargo.lock / deny.toml / rust-toolchain.toml
├─ src/  lib.rs  main.rs  error.rs  security.rs  envelope.rs  cli.rs  api.rs
│        crypto/ (mod.rs, kem.rs, dsa.rs, kdf.rs, aead.rs, stream.rs, wrap.rs)
│        files/  (mod.rs, format.rs, archive.rs, paths.rs)
├─ tests/  integration_*.rs   (+ tests/kat/ for known-answer tests, tests/cli_help.rs)
│        (internal tests: src/**/<module>_tests.rs, included only via #[cfg(test)] mod)
├─ scripts/  check_limits.sh  (line limits, no #[test] in production files)
├─ docs/  THREAT_MODEL.md  FORMAT.md  FILE_FORMAT.md  CRYPTO.md
├─ README.md (DE/EN)  SECURITY.md  CONTRIBUTING.md  CODE_SIGNING_POLICY.md
├─ LICENSE (Apache-2.0)  NOTICE  CLAUDE.md  docs/ROADMAP.md
└─ .github/workflows/ci.yml  dependabot.yml
```

## 7. Roadmap (step by step)

Each step is completed only after a green `cargo test` and approval. At most 300 lines per file.

### Step 0: Project skeleton
- Task: Cargo project, lints (`forbid(unsafe_code)`, Clippy configuration), `error.rs` (`thiserror`, no secrets in error texts), CI skeleton with line limit check.
- Test: empty build and lint on both platforms.

### Step 1: Core crypto (`crypto/`)
- Task: ML-KEM and ML-DSA key generation, AES-256 key generation, Argon2id derivation, AES-256-GCM encryption/decryption of the private key.
- Tests:
  - Roundtrip: generate, encrypt, decrypt with the correct passphrase; KEM encaps/decaps and sign/verify work with the restored key.
  - Failure on a wrong passphrase, on every single manipulated byte (ciphertext, tag, nonce, salt, AAD/metadata) and on truncated data.
  - Known-answer tests (NIST test vectors) for ML-KEM/ML-DSA, as far as the crate allows.
  - KDF limits: too weak and too high parameters are rejected.
  - Zeroize: type-level test that all secret types are `ZeroizeOnDrop`/`Zeroizing`, plus a test that `zeroize()` actually zeroes the buffer. Honest docs on the limits.
  - Nonce uniqueness over many encryptions.

### Step 2: Validation & passphrase (`security.rs`)
- Task: strength check (section 3.3), entropy estimation, generator.
- Tests: weak passphrases are rejected with a comprehensible reason (too short, missing classes, patterns, blocklist); strong ones are accepted; over N runs the generator always returns valid, mutually different values with the expected length and class coverage; the entropy value matches the formula; Unicode edge cases.

### Step 2a: Memory and process hardening (`hardening/`)
- Task: lock memory pages holding secrets (mlock/VirtualLock, page counter), core dump block and "not dumpable" (Linux), immediate zeroing after use; without own `unsafe` code. Details: `docs/MEMORY_HARDENING.md`.
- Tests: lock/unlock, shared pages, continuing when locking is forbidden, core dump limit.

### Step 2b: Word lists and word model (`security/dictionary.rs`)
- Task: entropy estimation by the word model (letter sequences at most like words, list words ≈ 12.9 bits, digits log2(10), repeated separators 1 bit) with embedded word lists (EFF, BIP-39, German Diceware lists); reason "consists mostly of words".
- Tests: compound words are rejected (e.g. "FIPS-140-validiert"), long sentences and random characters accepted, formula values recomputed.

### Step 3: Container (`envelope.rs`)
- Task: structure (section 4), serialisation, deserialisation, validation of the metadata.
- Tests: roundtrip; rejection of unknown fields, wrong version, oversized or badly encoded data; path conventions Windows (`C:\Users\...`, backslashes) and Linux (`/home/...`) via `PathBuf` and `tempfile`; atomic writing; file permissions on Linux; fuzz test or property test (`proptest`) for the parser (no panics).

### Step 3a: File and folder encryption (`files/`, `crypto/stream.rs`, `crypto/wrap.rs`)
- Task: implement section 4a: streaming AEAD, wrapping the file key (passphrase, ML-KEM recipient), header, archive format for folders, path check, atomic output, content checksum.
- Tests: roundtrip of empty, small, chunk-aligned and large files (several chunks); folders with subfolders, empty folders and Unicode names; manipulation of every header byte and of chunks (flip, reorder, truncate, append); wrong passphrase or wrong key; malicious archives (path traversal, absolute and Windows paths, symlink entries, too many entries, wrong checksum); no partial output on errors; an existing target is not overwritten; property tests for header and archive parsers (no panics).

### Step 4: CLI (`cli.rs`, `clap` + `dialoguer`)
- Task: interactive menu **and** non-interactive subcommands (`generate`, `validate`, `inspect`, `export`, `passphrase`, `encrypt`, `decrypt`, `help`). Hidden passphrase input, confirmation before overwriting, output only to paths chosen by the user (path validation).
- **Least privilege:** The CLI needs no administrator/root rights and prints a clear warning when started with such rights. First call at startup: `hardening::harden_process()`.
- **Built-in help (bilingual DE/EN, via `--lang de|en`, default from the system locale):**
  - `--help` and `-h` globally and per subcommand, each with description, parameters, examples and exit codes.
  - `pqkeep help <topic>` with topics: `passphrase` (rules and generator), `files` (file/folder encryption, modes, limits), `algorithms` (ML-KEM/ML-DSA/AES, parameter sets), `container` (format and metadata), `security` (security notes and limits), `verify` (verifying release signatures).
  - In the interactive menu an entry "Hilfe / Help" and context-specific short hints for every input (e.g. passphrase rules, note on plaintext metadata).
  - Man page (`clap_mangen`) and shell completions (`clap_complete`, bash/zsh/fish/PowerShell) are generated via the subcommands `pqkeep completions <shell>` and `pqkeep man`, without network access.
- Tests (in separate files): simulated input (integration tests with `assert_cmd`), successful export of the container, re-reading and decrypting, clean error messages on invalid input, exit codes. Help tests: every subcommand and every help topic returns text in **both** languages, `--help` contains at least one example, no help text contains sample secrets that look like real credentials.

### Step 5: API (`api.rs`, Axum)
- Task: endpoints `POST /v1/generate`, `POST /v1/validate`, `GET /v1/health`. Strict JSON schemas. File/folder encryption (section 4a) is deliberately **not** available via the API.
- Hardening: default bind **127.0.0.1**, binding to other interfaces only explicitly and with a warning (document TLS termination by a reverse proxy); authentication by token from file/environment (constant time); body size limit, timeouts, rate limiting; Argon2 work in `spawn_blocking` with a semaphore (limit on parallel KDF jobs against DoS); no secrets in logs; generic error responses without internal details. `/v1/validate` pads every response to a fixed minimum duration so that the response time allows no conclusions about the structure of the passphrase (the check itself is not constant-time). Token comparison in constant time (`subtle`).
- Tests: HTTP integration tests for all endpoints (success, invalid input, missing auth, oversized bodies, manipulated containers, concurrency limit).

### Step 5a: Sandboxing (Linux)
- Task: restrict privileges after startup. **Landlock**: file access only to the paths chosen by the user (CLI) or configured paths (API). **Seccomp-BPF**: only required system calls; in the CLI no network, no `execve`, no `ptrace`; the API additionally only `accept` on its own socket. Separate profiles for CLI and API, derived from the system calls actually used (incl. Argon2 threads). Older kernels without Landlock: warning instead of abort. Windows: no equivalent mechanism without major effort (AppContainer) – documented.
- Tests: forbidden accesses (file outside the allowed set, network in the CLI, `execve`) fail; normal flows (generate, encrypt/decrypt, API requests) work unchanged.

### Step 6: CI/CD & documentation
- Task: complete `ci.yml` (section 5), `release.yml` with signing (section 5a), `SECURITY.md` (reporting channel), `THREAT_MODEL.md`, `FORMAT.md`, bilingual `README.md` (installation, usage, security notes, limits, release verification).
- Tests: workflow runs green on Linux and Windows; beta dry run of the release workflow including automatic verification of attestation, signature and checksum; documentation examples are run as doctests or smoke tests.

### Step 7: Final review
- Task: security self-review (checklist: secrets in logs/errors, `unwrap`/`expect` in production paths, panics, parameter limits, dependency tree, measures from 5b implemented), `cargo audit`/`deny` without open findings, publish the first signed beta (`v0.1.0-beta.1`) and reproduce the verification according to the instructions.

## 9. Planned updates (after `v0.1.0-beta.1`)

Each update is its own step with plan, approval, tests and Definition of Done. Order by dependencies.

### U1: Digital signatures (ML-DSA-87)
- Sign a file with one's own private ML-DSA key; detached signature file (`<file>.pqsig`) with format version, algorithm, key ID of the signer, SHA3-512 of the file, timestamp, context string and signature. Large files are hashed streaming (not loaded into memory). Format: `docs/SIGNATURE_FORMAT.md` (v1, ML-DSA-87 only; file name not signed; timestamp is a claim of the signer).
- Verify with the public key: output clearly `[VERIFIED]` or `[INVALID]` (exit code 0 or ≠ 0); display of the signer's key ID/fingerprint.
- **Honest assessment:** The signature proves that the file is unchanged and was signed by the holder of the private key. Who that holder is must be confirmed via the fingerprint through a second channel. It is **not** a qualified electronic signature under eIDAS (that would require a qualified certificate and a trust service provider); it is therefore not "legally binding" in the legal sense.
- Extension for `.pqkf`: optional sender signature in the container (replaces the earlier entry "optional ML-DSA signature of the sender").
  - EN: Implemented (#44) as format v3 ([V3_SIGNED.md](V3_SIGNED.md)): `pqkeep encrypt --sign-with <key>` (optional `--sign-factor-file`), `decrypt`/`check` always verify and name the sender, `--signer <pub>` requires a specific sender (else exit code 7, no output); `inspect` shows the sender unverified. Menu and context menu offer the signature since #287; the REST API does not (no file encryption there).

### U2: Multiple recipients (multi-recipient container)
- One random AES-256-GCM file key (as before); in the header one entry per recipient (ML-KEM encapsulation, default ML-KEM-1024, recipient ID, wrapped key). Each recipient opens with their own private key; no shared password.
- Limits: maximum number of recipients (e.g. 64), new `format_version` with downgrade protection, tests for every recipient, wrong/missing recipients, manipulated entries.
- Decision in the plan: recipient IDs visible (quickly finding one's own entry) or hidden (trial decryption, more privacy). Draft together with U0: [V2_DRAFT.md](V2_DRAFT.md) (proposal: visible). Optional anonymous recipients as an exception: U5 (#316).
  - Implemented in the core (#46) and on the command line (#47): repeated `--to` (up to 64, any ML-KEM level), optionally with an own passphrase (`--with-passphrase`, also with a factor file); a single recipient stays v1. Menu and context menu ask "another?" after each confirmed recipient; only the menu offers the additional own passphrase.

### U3: Setup wizard (console)
- On first start a coloured, interactive console wizard (terminal UI crates, chosen in the plan): 1. secure master passphrase (rules from 3.3, Argon2id), 2. own key pair ML-KEM-1024 (encryption) and ML-DSA-87 (signatures), 3. optionally register the context menu (U4), 4. introduction and emergency backup (copy of the key files to a chosen location, notes on safe storage, test restore).
- Storage in the user profile (Linux `~/.local/share/pqkeep`, Windows `%APPDATA%\PQKeep`), permissions as in section 4. Can be run again (`pqkeep setup`), never overwrites without confirmation.

### U4: Context menu (right-click) with passphrase dialog
- Actions "Secure with PQC" / "Decrypt PQC" (later "Sign"/"Verify") in the file manager. Registration only at user level, without administrator rights, fully reversible: Windows `HKCU\Software\Classes\…\shell`; Linux Nemo actions (Cinnamon/Mint), Nautilus scripts, Dolphin service menus, Thunar actions (`uca.xml`, Xfce).
- Without a terminal a small input window for the passphrase opens. **Deviation from section 1 ("GUI is a non-goal"):** only this dialog, no application interface; implementation decided in the plan (e.g. existing system tools such as `zenity`/`kdialog` on Linux or a minimal native dialog on Windows). The passphrase is passed only via pipe/memory, never via arguments or environment variables.

### U5: Privacy and metadata (optional, configurable)
All features are **optional and off by default**; without an option formats and output stay unchanged (principle D3: a new format only when an option needs it; older versions report "unsupported", never silently). Configuration: per-call options, the `--privacy high` level sets the privacy options together, menu and context menu offer this level only, persistent defaults via profile/setup (#136, #48–#50) – no separate configuration file.
- **Random outer file names** (`--random-name`, #315): the `.pqkf` name reveals nothing about the content; the original name is stored encrypted in the archive and restored when decrypting. No format change. **Implemented** (CLI `--random-name`/`--privacy high`, `decrypt --original-name` or automatic, menu; context menu decrypts; details [FILE_FORMAT.md](FILE_FORMAT.md)).
- **Format draft v4** for padding, anonymous recipients, hidden sender and stream mode (#83): [V4_DRAFT.md](V4_DRAFT.md) (decisions P1–P9). Steps 1 (core: option bits, key commitment, trailer, content "stream"), 2 (`encrypt --stdin`, #83) and 3 (padding `--pad`) implemented; step 4 (anonymous recipients, **D1 exception**) implemented as **experimental** (#340); step 5 (hidden sender) and step 6 (complete `--privacy high`) implemented.
- **Padding** (`--pad`, #316): hides the exact file size with authenticated fill bytes (proposal PADMÉ, at most ~12 % overhead).
- **Anonymous recipients** (`--anonymous-recipients`, #316): slots without recipient ID, opened by trial decapsulation; **optional exception to D1** (visible IDs stay the default); **experimental** (#340), part of "privacy high" (ML-KEM-1024 only, warning, deselectable).
- **Hidden sender** (`--hide-sender`, #316, implemented): sender key and signature (U1) in the encrypted part (format v4, bit `HIDDEN_SENDER`); verifiable by recipients only, key commitment kept; "privacy high" hides the sender when signing.
- **Encrypted timestamps** (`--keep-times`, #123): modification time encrypted in the archive entry and set when decrypting (deviation from section 4a only with this option).
- **Encrypted extended attributes** (`--keep-xattr`, #123): `user.*` only by default; never automatically restore `security.*` (e.g. capabilities), `trusted.*`, `system.*`/ACLs or SELinux labels; never owners or setuid/setgid; size and count limits; Windows as a separate step.
- **Order:** #315 → format draft #316 together with #83 and **before #98** → archive extension (timestamps/attributes) in the backup epic (#123, #113); concept aligned with the vault index (#263). Every step with its own plan, format draft, tests and attack catalogue cases.

### Further updates
- Mirror mode for folders (structure preserved, files encrypted separately).
- Diceware generator with an own or public-domain word list (DE/EN), no CC BY list (section 5c).

## 8. Definition of Done (per step)

- [ ] Plan presented and approved
- [ ] Production files ≤ 300 lines, functions ≤ 50, test files ≤ 400; tests only in separate files
- [ ] Comments/docs/help texts bilingual (DE/EN)
- [ ] `fmt`, `clippy -D warnings`, `cargo test --locked` green on Linux **and** Windows
- [ ] No hard-coded secrets, no `unwrap()`/`expect()` in production code
- [ ] Negative and boundary tests present, not only the success case
- [ ] Short summary: what was built, what was tested, known limitations


Runtime follow-up #147: plaintext file staging is removed; detached-hash input,
in-place AEAD workspaces, rekey framing and generated API tokens use locked storage.
HTTP/1 ingress uses protected Hyper owners and locked serde_json scratch; external
router callers retain responsibility for their upstream allocations. Decrypted archive
names and conflict keys use ConfidentialText; ListEntry.path requires explicit expose(),
without automatic plaintext serialization, Clone or Debug disclosure. Listing.entries
uses ConfidentialEntries for records: fixed capacity locked before the first private
record, without reallocating kind/size/owner data. Conversion from caller-owned Vec
storage is fallible and remains an explicit external ownership boundary. Listing JSON
retains pqkeep-list/1 and writes borrowed paths after complete authentication.
TokenHash::of/verify are fallible because memory locking is mandatory. Typed seeds and
private hash state are locked before private population. Provider constructors and
process/helper support remain open; see the [platform plan](security/PLATFORM_SUPPORT_PLAN.md).
No complete closure claimed. Verified Main merges are authorized; machine policy changes
remain separately gated.

Partial R6 remediation: NFKC reuses pinned Unicode primitives with locked character,
sorting and class-count workspaces instead of TinyVec/standard-sort scratch. Preserve
passphrase bytes and limits; compare every Unicode scalar and the complete Unicode18
conformance corpus. Other private provider construction/workspaces remain open.

The owned provider wrapper retains a fixed, completely locked allocation. Drop the
provider in place first, wipe every former allocation/padding byte, then unlock and
deallocate. Never reconstruct replacement state during destruction. Private internal
provider workspaces remain open findings.

Internal UTF-8 character offsets, non-overlapping dictionary spans and per-character
pattern masks are held in fixed locked buffers before their first private write.
Wipe full allocations before unlocking; propagate lock failure without an unlocked
fallback assessment. Dictionary selection, entropy formula and intentionally public
coarse assessment results remain unchanged. See
[ASSESSMENT_METADATA_PLAN.md](security/ASSESSMENT_METADATA_PLAN.md).

Partial R7 capability: explicit harden_process adds/verifies current-process Windows
WER NOHEAP, reported separately from complete/core_dumps_disabled/not_dumpable, which
remain false. External host policy and password helpers remain open; no registry, ACL
or system changes. A partial mitigation never satisfies the complete-process contract.

Partial R8 remediation: internal archive framing bytes/counts and temporary entry
records use fixed SecretBuffer owners locked before private population. Archive
paths no longer return decrypted arrays or use to_le_bytes scratch arrays. Reader,
writer and entry preparation propagate lock failures; consumers borrow metadata.
Preserve archive wire format and public list/check/extraction contracts. This does
not eliminate all compiler/register copies or OS filesystem metadata; provider and
helper gaps remain open. See the [plan](security/ARCHIVE_METADATA_PLAN.md).

R6 feature repair: production builds explicitly activate blake2/zeroize, including
without the API; argon2/zeroize does not forward this flag. This enables existing
Drop wiping of Blake2's private h/t core state. Preserve package identities, sources,
checksums, versions and KDF behavior. Feature activation does not replace prelocked
workspaces; private construction, compression, hash output and worker boundaries
remain open. See the [plan](security/BLAKE2_DROP_FEATURE_PLAN.md).

R8 owner step: ConfidentialText also prelocks its private SecretBytes descriptor
using existing SecretState. Name bytes remain separately locked; outer tree handles
contain fixed public owner geometry. Explicit Zeroize preserves valid empty text;
Drop destroys the inner owner while locked and wipes its entire former allocation
before unlocking. Listings prepare public empty slots and fill name/kind/size
directly in the locked record, rolling the slot back on failure. Preserve budgets,
ordering and disclosure boundaries. Tree topology, other path workspaces and R6/R7
remain open. See the [plan](security/METADATA_OWNER_PLAN.md).

R8 base owner: SecretBytes keeps its variable byte-buffer descriptor in existing
stable SecretState, locked before private population. Empty values also require
this guard. Fallible reservation and payload locking occur directly in the guarded
descriptor before copying; private growth is refused. new(Vec) remains an explicit
caller ownership boundary without a payload copy. Lock failures wipe transferred
caller bytes; Drop destroys the buffer while locked and wipes its entire former
descriptor allocation before unlocking. Preserve public APIs. See the
[base plan](security/BYTE_OWNER_PLAN.md).

R8 typed owners: reviewed char/usize/bool/WordSpan/ListEntry/u16 buffer descriptors
use SecretWorkspace to enter stable locked SecretState before reserving. Lock the
full payload capacity before defaults/private population; no private growth. Use
concrete reviewed buffer drop markers, without a blanket generic contract. Explicit
caller list transfer avoids payload copies and wipes on lock failure. Preserve public
API/normalization/listing/output contracts. Other scalar/path/source/output/tree data
and provider/helper gaps remain open. See the [typed plan](security/TYPED_OWNER_PLAN.md).

R8 lock bookkeeping: a fixed start/end record replaces the additional per-range
page-address allocation. Release only the successfully acquired contiguous prefix;
shared pages stay locked until the last user releases them. Geometry/rounding/budget/
refcount overflow cannot report a complete lock. Wipe owned record fields after
release. Shared registry, temporary stack/compiler copies and remaining R6/R7/R8
boundaries remain open. See the [scoped plan](security/LOCK_RANGE_PLAN.md).

R8 path components: seven internal path validations use fully validated borrowed
iterators instead of ordinary reference vectors. Check the entire path before
passing components to filesystem creation; preserve Unicode/sigma folding, byte/
depth limits and conflict rules. Preserve public validate()->Vec and
PathSet::insert(&[&str]) contracts; normalized keys still require locked storage.
Public caller vectors, source/output paths, tree/scalar metadata and stack/compiler
copies remain open. See the [component plan](security/PATH_COMPONENT_PLAN.md).

R6/R8 caller seeds: borrow fixed typed 32/64-byte seeds directly from prelocked
SecretBytes, without a private array copy or an additional typed owner. Validate
exact length before construction; lock descriptors and payload before private copy.
Existing seed payloads were already locked; remove additional inner seed Vec
descriptors. Checked array views borrow their owner and reject wrong sizes. Preserve
strict failure, explicit early wiping and full former-allocation wipe before unlock.
Provider calls and public bytes remain unchanged. Provider-retained seeds, expanded
state, construction/scratch and remaining R6/R7/R8 boundaries stay open. See the
[seed plan](security/SEED_OWNER_PLAN.md).

Argon2 workspace (#147): reuse SecretWorkspace<Block> to lock the nested Vec
descriptor before allocation, and fully lock the Block payload before default
initialization and private processing. Add only a concrete reviewed wiping-drop
marker; preserve parameters, block count, profiles, parallelism and output bytes.
Actual descriptor/payload/move/lock-denial checks and independent KATs are required.
Provider Block value copies, prehash/Blake2/Rayon stacks and remaining R6/R7/R8
boundaries stay OPEN; no complete Argon2 protection claim.
See the [Argon2 plan](security/ARGON_WORKSPACE_OWNER_PLAN.md).

R7 terminal input: Linux reads with rustix directly into prelocked SecretBytes;
Windows uses caller-protected native record/UTF16/UTF8 storage. No ordinary private
console Key/escape Vec or complete native record by-value copy. Check alignment
and size inside the protected allocation; volatile overwrite of every record byte,
including padding, before safe access/return/unwind. Strict invalid UTF8/UTF16
rejection, bounded repeats and whole-character backspace; prompt follows locks and
mode setup, normal success/error paths check restoration. Native Linux PTY/Windows
input tests are acceptance gates. Other-platform providers, OS input queues,
GUI/real IME, private scalars/compiler/stack/registers and complete process/dump/
isolation remain OPEN. No new unprotected fallback. See the
[terminal plan](security/TERMINAL_INPUT_PLAN.md).

Select record alignment using checked byte ranges only. Only a successful native
read with exactly one record yields an initialized borrowed view; its exclusive
guard borrow prevents another overwrite. Check EventType before borrowing the key
union variant, then read ordinary fields safely. Native calls, checked union
access and full padding wiping retain their justified unsafe boundaries. See the
[borrow plan](security/SAFE_RECORD_BORROW_PLAN.md).

Hold safe mode continuously through confirmation/retries. Linux verifies flags/read
timing before the first prompt; error/cancel/unwind uses TCSAFLUSH to discard queued
suffixes before releasing echo, while success preserves typeahead. Windows verifies
actual input capability rather than only GetConsoleMode bits and opens its own
existing CONIN$ read/write handle before private input for cleanup and mode control.
Read back mode through both the owned and original input handles, supporting
ordinary read-only stdin handles. Report flush failure without silently restoring
echo. No ACL/token/user-right changes. Future input arriving after operation completion
is outside this guarantee. Microsoft: [flush contract](https://learn.microsoft.com/en-us/windows/console/flushconsoleinputbuffer),
[standard/CONIN$ handles](https://learn.microsoft.com/en-us/windows/console/console-handles).

R6/R8 fixed owners: populate hash output, HKDF PRK and result directly in exact-sized
prelocked SecretBytes through a length-checked mutable Output borrow; return the
same owner without a private typed output Vec or array value. HMAC state/scratch
and archive framing/records reuse existing SecretWorkspace with the inner buffer
descriptor locked before allocation. Only concrete reviewed drop markers; preserve
failure before private use and wipe-before-unlock. Native tests must observe actual
nested descriptor/payload locks before processing and after owner moves. This does
not establish complete provider/compiler/process protection; remaining R6/R7/R8
boundaries stay OPEN. See the [fixed owner plan](security/FIXED_WORKSPACE_OWNER_PLAN.md).

R8 parser protection record: place the public-empty LockedRange in a stable locked
SecretState before acquiring pages in place. Refuse replacement of active/partial
records and reject metadata-lock failures before payload use. Scratch wiping still
precedes payload unlock/free; the range destructor wipes fields while metadata stays
locked. Parser ownership below extends protection to parser/scratch descriptors
and SliceRead/index/depth. Shared registry and compiler transit remain OPEN;
no full parser/transit guarantee. See
[plan](security/PARSER_PROTECTION_OWNER_PLAN.md).

R8 parser state: lock the public-empty concrete SliceRead parser in SecretState,
then reserve its embedded scratch Vec and protect its entire capacity. Only then
bind source/index in place. Synchronous one-shot scope; refuse active/reused
states, inadequate capacity, extended numeric modes and disabled recursion limits. SliceRead
scratch and iterative IgnoredAny frames are each bounded by input length; the
latter are not limited to recursion128. Input length+128 remains conservative.
Discard private positions before heap retention and never restore them; preserve
ordinary diagnostics/classification. Concrete parser destruction wipes scratch
before unlock/free; SecretState then wipes the entire inline owner before unlock.
No guarantee for arbitrary visitor outputs, error category, provider internals,
GUI/process protection, other owners or scalar/compiler/stack transit. Native
tests must demonstrate locks before allocation/binding, moves, wiping/unwind and
actual lock refusal. See [parser state plan](security/PARSER_STATE_OWNER_PLAN.md).

R6 work in progress: borrowed lattice codecs without an extra CBD decoding
polynomial. KEM key generation prelocks state, three private payloads and complete
sampling/NTT/product/hash/XOF workspace before seed processing. Root selects the
opt-in SHA3/SHAKE provider with borrowed portable Keccak scratch and reader finalization
without private return values. No private sponge conversion arrays or new unsafe
casts. This protected mode may lose ARM SHA3 acceleration. KEM PKE also uses complete
borrowed prelocked operation storage, including confidential recomputed candidate
ciphertext. Native acceptance and DSA/AES/Argon2 proofs stay open; no full R6 closure.

R7/R8 work in progress: actual archive/source read ingress converts native paths
into prelocked UTF8/UTF16 destinations. Root forbid remains; necessary native
Windows calls stay in the narrow platform adapter. Other traversal/target/temp
paths and process/helper gaps remain open; see
[native path scope](security/NATIVE_PATH_VALIDATION.md).

R7/R8 work in progress: actual source collectors and archive writers use prelocked
source records, occupancy, sort indices and iterator state. Fallible growth copies
only between protected targets; stable ordering without ordinary record sorting
scratch. Native traversal, skip/filesystem intermediates and other R7/R8 gaps
remain open; see [source collection](security/SOURCE_RECORD_VALIDATION.md).

EN: R7/R8 top-level names share the protected archive-reader PathSet. A public
build-time Unicode table replaces private runtime expansion arrays; original
name/wire bytes stay intact, sigma conflicts are rejected before writing.
See security/CONFIDENTIAL_NAME_FOLDING.md.

EN: R7/R8 source collection captures native metadata directly in prelocked
libc/SDK records without private std::fs::Metadata return values. No-follow and
Windows reparse/sharing semantics stay explicit. Full local/native acceptance
pending; see security/SOURCE_METADATA_VALIDATION.md for the actual boundary.

EN: R7 Linux CLI must establish/read back core limits and dumpability before
argv/secret ingress. Native core readback is fallible; unknown/refused queries
confirm no capability. Static bilingual startup failure replaces panic.
Windows/host/helper acceptance remains open: security/LINUX_STARTUP_CAPABILITY.md.


EN: R8 skipped records use a prelocked arena, growth state and concrete iterator instead of Vec<Skipped>/String. path()/reason()/try_iter() are fallible borrow APIs; Skipped/Report Debug is redacted. Lossy OS-name conversion writes directly to locked output, including prelocked concrete Windows UTF16 iterator state. Scope and acceptance: security/SKIPPED_RECORD_VALIDATION.md.
DE: Gesperrte Skip-Retention und explizite fallible Ausgabe; übrige R7/R8-Verträge bleiben erforderlich.


EN: Linux source traversal reuses rustix::RawDir with prelocked caller buffer, actual iterator/record, name/permutation/sort arenas and cursor. Its actual Linux path no longer uses ordinary read_dir/DirEntry/file_name/PathBuf traversal containers. Borrow native paths and retain bounded depth-first ordering/skip behavior. No new own unsafe boundary; Windows traversal and full source-race338 remain open. Acceptance: security/LINUX_DIRECTORY_VALIDATION.md.
DE: Echte Linux-Traversierung gesperrt; übrige Plattform-/Ziel-/Report-/Helper-/Host-Verträge weiterhin erforderlich.


EN: A direct synchronous NT directory caller with prelocked actual SDK status/output storage is under verification for upcoming Windows source traversal. Private handle construction rejects foreign/asynchronous handles; partial responses/overflow never mean EOF. Production walker remains unmigrated; no overall closure. Scope: security/WINDOWS_DIRECTORY_CALLER_VALIDATION.md.
DE: Native Fixtures und vollständige Windows-Produktionscaller noch abnehmen.

EN: Follow-up production Windows traversal uses the protected NT caller. Native name/sort arenas, UTF16 paths and directly protected WTF8 keys preserve std ordering, including unpaired surrogates; fallible direct source-slot copies avoid intermediate PathBuf containers. The shared Linux/Windows walker preserves skip/depth rules. Checked NT record boundaries and verbatim path reconstruction add no root unsafe. Actual acceptance and remaining boundaries: security/WINDOWS_TRAVERSAL_VALIDATION.md.
DE: Produktionsimplementierung; vollständige native Abnahme und übrige R7/R8-Verträge weiterhin erforderlich.

EN: R7/P5 follow-up keeps own dialog/password/receiver children under a drop
guard until reaped, including errors/unwind. Password windows check receiver
exit and have a15-minute input deadline. Own pipe reader threads are stopped
and joined on cancellation; EOF draining after child exit has a five-second
deadline per reader. IO/thread errors never become successful empty output.
Narrow Windows readiness FFI and actual acceptance:
security/CHILD_LIFECYCLE_VALIDATION.md.
DE: Verifizierte native Helper-Speicher, vollstaendige Prozess-/Host-Policy und
geschuetzte Kontextausgabe bleiben im selben gemeinsamen PR erforderlich;
kein Gesamtabschluss von R7/R8.

EN: R8 output paths use prelocked native owners and actual component/temporary/
output state. Native file/directory creation borrows protected CStr/UTF16 while
preserving exclusivity/0600/0700/Windows sharing. Lock failure never means successful
target absence. Scope and actual acceptance: security/OUTPUT_PATH_OWNERSHIP_VALIDATION.md.
DE: Veroeffentlichen/Aufraeumen/Identitaet und verbleibende Plattform-/Helper-/
Transportzeilen weiterhin beheben und gemeinsam abnehmen; kein R7/R8-Abschluss.

EN: Follow-up protects actual identity SDK output before capture and integrates
Main365 source protection with verified directory handles. Linux publication,
rename, unlink and unnamed-path conversion stay protected; unsupported atomic
no-replace fails instead of a racy replacement fallback.
DE: Lokaler Umfang und ausstehende native/Gesamtabnahme bleiben in
security/OUTPUT_PATH_OWNERSHIP_VALIDATION.md dokumentiert; kein R7/R8-Abschluss.

EN: Main368 follow-up retains protected reports/children while integrating
leftover detection. Windows rename uses a prelocked SDK record, workspace
and UTF16 path; retained original source names use ConfidentialPath. Native/full
acceptance and remaining buffers are still required.
DE: Draft-Push-CI prueft denselben Umfang; offene Git-Abstammung und gemeinsame
R7/R8-Abnahme verhindern weiterhin einen Main-Merge.

EN: Original-target selection prelocks actual target/search/format records and
uses ConfidentialPath instead of retained PathBuf values. ChooseTarget is
fallible; decrypt_original returns a protected owner, borrowed by CLI consumers.
Lock/IO failure never becomes a free candidate. Rust migration and tests:
security/CONFIDENTIAL_TARGET_SELECTION.md.
DE: Uebrige Prozess-/Helper-/Transportzeilen und Gesamtabnahme bleiben offen.
