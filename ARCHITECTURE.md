# Architecture

**English** | [Deutsch](ARCHITECTURE.de.md)

A map of the code for newcomers: what lives where, how a command flows through the program, where
the trust boundaries are and which rules must hold when you change something. Details are in the
linked documents; the binding requirements are in the specification
([EN](docs/en/reference/SPEC.md), [DE](docs/en/reference/SPEC.md)).

### Big picture

PQKeep is **one Rust crate** with a library (`src/lib.rs`) and two binaries, plus the small
platform crate `platform/pqkeep-platform` and patched copies of dependencies in `vendor/`. All
cryptography, formats and file handling live in the library; the binaries only parse input, ask for
secrets and call the library.

```mermaid
flowchart TD
    user([User / script]) --> main["pqkeep (src/main.rs)"]
    fm([File manager context menu]) --> pqkeepw["pqkeepw.exe (Windows launcher, src/bin/pqkeepw.rs)"]
    pqkeepw --> main
    main --> cli["src/cli/ – arguments, menu, guided flows, dialogs, JSON output"]
    cli --> api["src/api/ – local REST API (feature api)"]
    cli --> lib
    api --> lib
    subgraph lib["Library (src/lib.rs)"]
        files["files/ – .pqkf encryption"]
        envelope["envelope/ – key files"]
        sign["sign/ – .pqsig signatures"]
        security["security/ – passphrase rules"]
        crypto["crypto/ – primitives"]
        hardening["hardening/ – memory, sandbox"]
        files --> crypto
        envelope --> crypto
        sign --> crypto
    end
```

### Where is what

| Path | Responsibility | Start reading |
|---|---|---|
| `src/crypto/` | ML-KEM, ML-DSA (RustCrypto crates), AES-256-GCM, Argon2id, STREAM construction, key wrapping, factor file, v2 key derivation, secret containers, OS randomness | `mod.rs`, `secret.rs`, `stream.rs` |
| `src/envelope/` | Key files (`*.key.json`, v1 and v2) and public key files: strict JSON parsing, metadata, timestamps, size limits, permission checks | `mod.rs`, `keyfile.rs`, `parse.rs` |
| `src/files/` | Encrypted files and folders (`.pqkf`): binary header v1/v2, access slots, archive format, path rules, walking the source, safe output, `check` | `mod.rs`, `encrypt.rs`, `decrypt.rs`, `format.rs` |
| `src/sign/` | Detached ML-DSA-87 signatures (`.pqsig`) over SHA3-512 | `mod.rs`, `format.rs` |
| `src/security/` | Passphrase strength (NFKC, patterns, word lists, entropy), generator | `mod.rs`, `policy.rs` |
| `src/hardening/` | Memory locking, core dump block, Linux sandbox (Landlock + seccomp profiles and system call lists) | `mod.rs`, `sandbox/mod.rs` |
| `src/api/` | REST API (`pqkeep serve`, feature `api`): token, rate limit, guards, handlers | `mod.rs` |
| `src/cli/` | Everything user-facing: argument definitions, commands, interactive menu, guided flows (`guide/`), context menu and windows (`context*`, `dialog/`), `integrate` (file manager entries), texts DE/EN, `--json` | `mod.rs`, `args.rs`, `files_cmd.rs` |
| `src/fsutil.rs`, `src/fs_identity.rs`, `src/error.rs` | Handle-based writing and publishing without replacing (Linux `O_TMPFILE`/`linkat`, Windows handle rename), file identity checks for sources and outputs; central error type without secrets | `fsutil.rs` |
| `platform/pqkeep-platform/` | The only place with Windows FFI (console, file identity, rename/delete by handle, protected directories); every `unsafe` block has a `SAFETY` comment, the main crate stays `forbid(unsafe_code)` | `src/lib.rs` |
| `vendor/` | 21 narrowly patched copies of upstream crates (RustCrypto, hyper, axum, serde_json, region) for memory hardening; algorithms unchanged. Published on crates.io as `pqkeep-<name>` ([all forks](https://crates.io/users/SpecterAoD)) | `vendor/README.md` |
| `tests/` | Integration tests, grouped by prefix: `crypto_*`, `envelope_*`, `files_*`, `sign_*`, `security_*`, `hardening_*`, `sandbox_*`, `api_*`, `cli_*`; known-answer vectors in `tests/kat/` | `tests/common/mod.rs` |
| `fuzz/` | `cargo-fuzz` targets for all parsers (key files, public keys, `.pqkf` headers v1/v2, archive paths, stream tampering, passphrases, API requests) | |
| `scripts/` | Line-limit check, workflow policy, release packaging and checks, v2 reference implementation in Python | `check_limits.sh` |
| `docs/` | Formats, threat model, sandbox, API, release, CI security | see the README table |

Unit tests of internal functions live next to the module as `<module>_tests.rs`; production files
contain no `#[test]`.

### How a command flows

1. `main.rs` → `cli::run()`: process hardening first (`hardening::harden_process`: no core dumps,
   not dumpable on Linux), root warning. Memory holding secrets is locked per secret
   (`hardening/memlock.rs`).
2. Without arguments in a terminal the **menu** starts. Each menu action runs as a **separate
   `pqkeep` process** – the menu process itself never handles passphrases or keys.
3. With arguments: `clap` parses (`cli/args.rs`). Guided flows (missing input in a terminal) also
   start separate processes.
4. **Sandbox before any input:** `cli/access.rs` computes exactly the paths this command may touch;
   `hardening/sandbox` applies Landlock and seccomp. From here on the process cannot open other
   files, start programs or use the network (Linux).
5. Secrets are read (`cli/io.rs`, `cli/unlock.rs`): hidden prompt, `--passphrase-stdin` or
   `--passphrase-file` – never arguments or environment variables.
6. The library does the work, e.g. `files::encrypt`: walk the source → archive → STREAM
   (AES-256-GCM, 64 KiB chunks) → temporary file → rename only after success; never overwrite.
7. Output as text or one JSON object (`--json`, `docs/en/user/JSON.md`) with stable exit codes 0–7.

The **context menu** (`integrate`) starts `pqkeep context …` (Linux) or `pqkeepw.exe` (Windows); the
passphrase window (zenity/kdialog or PowerShell) hands the passphrase over a pipe to a child
process that runs with the full sandbox (`docs/en/user/INTEGRATION.md`).

The **API** (`pqkeep serve`) opens its token file and socket before the sandbox, then may only
`accept` on that socket; it offers key generation and passphrase checks, never file encryption
(`docs/en/user/API.md`).

### Trust boundaries

```mermaid
flowchart LR
    subgraph untrusted["Untrusted input"]
        pqkf[".pqkf files (anyone with a public key can create them)"]
        keys["key / public key / signature files"]
        req["API requests"]
        args["arguments, paths"]
    end
    subgraph process["pqkeep process (sandboxed on Linux)"]
        parse["strict parsers with limits"]
        core["library"]
    end
    subgraph secrets["Secrets"]
        pass["passphrase, factor file"]
        sk["private keys, file keys"]
    end
    untrusted --> parse --> core
    pass -- "prompt / stdin / file / pipe" --> core
    core -- "locked, zeroised memory" --> sk
    core -- "atomic write, no overwrite" --> out[("output files")]
    os[("OS: CSPRNG, Landlock, seccomp")] --- process
```

| STRIDE | Example in PQKeep | Main controls |
|---|---|---|
| Spoofing | foreign public key or forged API client | fingerprints checked out of band; API token (hash only, constant-time compare, lockout) |
| Tampering | manipulated `.pqkf`, key file or signature | AEAD with the full header as AAD, STREAM, strict parsers, downgrade checks |
| Repudiation | who signed a file? | ML-DSA signatures with key ID; not an eIDAS signature |
| Information disclosure | secrets in logs, swap, arguments | no secrets in errors/logs/argv/env, memory locking, zeroisation (best effort) |
| Denial of service | huge headers, Argon2 parameters, API floods | upper bounds when reading, API limits and memory budget |
| Elevation of privilege | exploit in a parser | Linux sandbox per command, no `unsafe`, fuzzing |

Full threat model: [`docs/en/reference/THREAT_MODEL.md`](docs/en/reference/THREAT_MODEL.md); CI and release:
[`docs/en/security/CI_SECURITY.md`](docs/en/security/CI_SECURITY.md).

### Rules that must hold when you change code

- **No `unsafe`** (`#![forbid(unsafe_code)]`), no `unwrap`/`expect` in production code.
- **Secrets** only in the secret types (`crypto/secret.rs`); never in `Debug`, errors, logs,
  arguments or environment variables.
- **New file access or system call?** Update `cli/access.rs` or the lists in
  `hardening/sandbox/syscalls.rs` – otherwise the command fails under the sandbox on Linux.
  `docs/en/user/SANDBOX.md` explains how the lists are derived.
- **Formats** are versioned: readers have upper limits and reject unknown versions; existing
  files must stay readable (v1 is still written when it is enough).
- **Output** is atomic and never overwrites (`fsutil.rs`, `files/output.rs`).
- **Limits:** production files ≤ 300 lines, functions ≤ 50, test files ≤ 400
  (`scripts/check_limits.sh`); comments and texts DE/EN (external contributions: English is enough).

### Planned changes (risk and migration)

| Change | Issue | Risk | How compatibility is kept |
|---|---|---|---|
| Versioned core API | #98 | callers break | adapter over the existing functions first |
| Core as its own crate | #99 | crates.io users, build | same formats and key semantics; CLI uses an adapter |
| Optional local daemon and IPC | #100, #101 | new attack surface | separate binary, opt-in, Unix socket/named pipe with peer checks |
| Sender signature in `.pqkf` | #44 | format change | new format version with downgrade protection; unsigned files unchanged |
| Stream mode (`--stdin`) | #83 | truncation | new content type; decrypt only into files |

---
