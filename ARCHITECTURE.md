# Architecture

A map of the code for newcomers: what lives where, how a command flows through the program, where
the trust boundaries are and which rules must hold when you change something. The binding requirements are
in the [specification](docs/en/reference/SPEC.md).

### Big picture

PQKeep is **one Rust crate** with a library (`src/lib.rs`) and a command line program (`src/main.rs`), plus the
hardening crate `crates/secretrun` and patched copies of dependencies in `vendor/`. The split into
five crates is planned ([ADR: Focused core](docs/en/development/ADR_FOCUSED_CORE.md)).

```mermaid
flowchart TD
    user([User / script]) --> cli["src/cli/ – arguments, prompts, output"]
    cli --> age["age/ – age files"]
    cli --> pgp["openpgp/ – OpenPGP files"]
    cli --> envelope["envelope/ – key files"]
    age --> envelope
    pgp --> envelope
    envelope --> crypto["crypto/ – key derivation, AEAD"]
    crypto --> hardening["hardening/ and crates/secretrun – sandbox, secret types, locked memory"]
```

### Where is what

| Path | Responsibility | Start reading |
|---|---|---|
| `src/crypto/` | AES-256-GCM, Argon2id, key wrapping, OS randomness, age and OpenPGP key material | `mod.rs`, `protect.rs` |
| `src/envelope/` | Key files (`*.key.json`): strict JSON parsing, metadata, limits, permission checks, `rekey` | `mod.rs`, `keyfile.rs` |
| `src/age/`, `src/openpgp/` | age and OpenPGP files with hybrid keys | `age_io.rs`, `pgp_io.rs` |
| `src/io/` | Race-free opening, safe output, leftovers | `mod.rs`, `output.rs` |
| `src/fsutil.rs`, `src/fs_identity.rs`, `src/fs_policy.rs` | Publishing without replacing, file identity, directory and permission rules | `fsutil.rs` |
| `src/error.rs` | Central error type without secrets | |
| `src/security/` | Passphrase strength (NFKC, patterns, word lists, entropy), generator | `mod.rs`, `policy.rs` |
| `src/hardening/` | Memory locking, process hardening, sandbox profiles (Landlock, seccomp) | `mod.rs`, `sandbox/mod.rs` |
| `src/cli/` | Commands, prompts, help texts, `--json` | `mod.rs`, `args.rs` |
| `crates/secretrun/` | The only place with `unsafe` of our own: secret types and page locks (without `unsafe`), secret stack and heap, register clearing. Every block has a `SAFETY` comment | `src/lib.rs` |
| `vendor/` | 20 narrowly patched copies of upstream crates; algorithms unchanged | `vendor/README.md` |
| `tests/` | Integration tests, grouped by prefix; known-answer vectors in `tests/kat/` | `tests/common/mod.rs` |
| `fuzz/` | `cargo-fuzz` targets: key files, passphrases, OpenPGP filter | |
| `scripts/` | Line limits, workflow policy, release packaging and checks | `check_limits.sh` |

Unit tests of internal functions live next to the module as `<module>_tests.rs`; production files
contain no `#[test]`.

### How a command flows

1. `main.rs` → `cli::run()`: process hardening first (no core dumps, not dumpable).
2. `clap` parses the arguments (`cli/args.rs`).
3. **Sandbox before any input:** `cli/access.rs` computes exactly the paths this command may touch;
   `hardening/sandbox` applies Landlock and seccomp. From here on the process cannot open other
   files, start programs or use the network.
4. Secrets are read: hidden prompt, `--passphrase-stdin` or `--passphrase-file` – never arguments or
   environment variables.
5. The library does the work: unlock the key file, process the stream on the secret stack and heap, write to a
   temporary file, publish only after success, never overwrite unasked.
6. Output as text (`inspect` also as JSON) with [stable exit codes](docs/en/user/JSON.md).

### Trust boundaries

```mermaid
flowchart LR
    subgraph untrusted["Untrusted input"]
        data["age and OpenPGP files, signatures"]
        keys["key files, certificates, recipients"]
        args["arguments, paths"]
    end
    subgraph process["pqkeep process (sandboxed)"]
        parse["strict parsers with limits"]
        core["library"]
    end
    subgraph secrets["Secrets (locked, wiped memory)"]
        sk["passphrase, private keys, file keys"]
    end
    untrusted --> parse --> core
    core --> sk
    core -- "published only after success" --> out[("output files")]
```

| STRIDE | Example in PQKeep | Main controls |
|---|---|---|
| Spoofing | foreign public key | fingerprints checked out of band |
| Tampering | manipulated file, key file or signature | authenticated formats, full header as AAD, strict parsers, downgrade checks |
| Repudiation | who signed a file? | OpenPGP signatures; not an eIDAS signature |
| Information disclosure | secrets in logs, swap, arguments | no secrets in errors/logs/argv/env, memory locking, wiping (best effort) |
| Denial of service | huge headers, Argon2 parameters | upper bounds when reading |
| Elevation of privilege | exploit in a parser | sandbox per command, no `unsafe`, fuzzing |

Full threat model: [`docs/en/reference/THREAT_MODEL.md`](docs/en/reference/THREAT_MODEL.md); CI and release:
[`docs/en/security/CI_SECURITY.md`](docs/en/security/CI_SECURITY.md).

### Rules that must hold when you change code

- **No `unsafe`** outside `secretrun`, no `unwrap`/`expect` in production code.
- **Secrets** only in the secret types (`crates/secretrun/src/secret*.rs`); never in `Debug`, errors, logs,
  arguments or environment variables.
- **New file access or system call?** Update `cli/access.rs` or the lists in
  `hardening/sandbox/syscalls.rs` – otherwise the command fails under the sandbox.
  [`docs/en/user/SANDBOX.md`](docs/en/user/SANDBOX.md) explains how the lists are derived.
- **Key file format:** readers have upper limits and reject unknown versions; every change needs maintainer
  approval.
- **Output** is atomic and never overwrites unasked (`fsutil.rs`, `io/output.rs`).
- **Limits:** production files ≤ 300 lines, functions ≤ 50, test files ≤ 400 (`scripts/check_limits.sh`);
  comments in English.
