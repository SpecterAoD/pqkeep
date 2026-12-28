# Architecture

A map of the code for newcomers: what lives where, how a command flows through the program, where
the trust boundaries are and which rules must hold when you change something. The binding requirements are
in the [specification](docs/SPEC.md).

### Big picture

PQKeep consists of six crates: the command line program `crates/pqkeep-cli`, age files in `crates/pqkeep-age`,
OpenPGP in `crates/pqkeep-openpgp`, the key container `crates/pqkeep-container`, the hardening library
`crates/secretrun` and `crates/pqkeep`, which re-exports the last three for crates.io, plus patched
copies of dependencies in `vendor/` ([ADR: Focused core](docs/ADR_FOCUSED_CORE.md)).

```mermaid
flowchart TD
    user([User / script]) --> cli["crates/pqkeep-cli – arguments, prompts, output"]
    cli --> age["crates/pqkeep-age – age files"]
    cli --> pgp["crates/pqkeep-openpgp – OpenPGP files"]
    cli --> container["crates/pqkeep-container – key files, key derivation, AEAD, file access"]
    age --> container
    pgp --> container
    container --> secretrun["crates/secretrun – secret types, locked memory"]
    cli --> hardening["hardening/ – process hardening"]
```

### Where is what

| Path | Responsibility | Start reading |
|---|---|---|
| `crates/pqkeep-container/src/crypto/` | AES-256-GCM, Argon2id, key wrapping, OS randomness | `mod.rs`, `protect.rs` |
| `crates/pqkeep-container/src/envelope/` | Key files (`*.key.json`): strict JSON parsing, metadata, limits, permission checks, `rekey` | `mod.rs`, `keyfile.rs` |
| `crates/pqkeep-age/` | age files with hybrid keys | `src/age_io.rs` |
| `crates/pqkeep-openpgp/` | OpenPGP files and signatures with hybrid keys | `src/pgp_io.rs` |
| `crates/pqkeep-container/src/io/` | Race-free opening, safe output, leftovers | `mod.rs`, `output.rs` |
| `crates/pqkeep-container/src/{fsutil,fs_identity,fs_policy}.rs` | Publishing without replacing, file identity, directory and permission rules | `fsutil.rs` |
| `crates/pqkeep-container/src/error.rs` | Central error type without secrets | |
| `crates/pqkeep-cli/src/security/` | Passphrase strength (NFKC, patterns, word lists, entropy), generator | `mod.rs`, `policy.rs` |
| `crates/pqkeep-cli/src/hardening/` | Process hardening: no core dumps, not dumpable | `mod.rs` |
| `crates/pqkeep-cli/src/cli/` | Commands, prompts, help texts, `--json` | `mod.rs`, `args.rs` |
| `crates/secretrun/` | The only place with `unsafe` of our own: secret types and page locks (without `unsafe`), secret stack and heap, register clearing. Every block has a `SAFETY` comment | `src/lib.rs` |
| `vendor/` | Patched copies of two upstream crates (`age`, `age-core`); algorithms unchanged | `vendor/README.md` |
| `crates/pqkeep-age/tests/`, `crates/pqkeep-openpgp/tests/` | Integration tests of the file formats | |
| `crates/pqkeep-container/tests/` | Integration tests of the key container; known-answer vectors in `kat/` | `common/mod.rs` |
| `crates/pqkeep-cli/tests/` | Tests of the program and across crates, grouped by prefix | `common/mod.rs` |
| `tests/` | Tests of the scripts (Python) | |
| `fuzz/` | `cargo-fuzz` targets: key files, passphrases, OpenPGP filter | |
| `scripts/` | Line limits, workflow policy, release packaging and checks | `check_limits.sh` |

Unit tests of internal functions live next to the module as `<module>_tests.rs`; production files
contain no `#[test]`.

### How a command flows

1. `main.rs` → `cli::run()`: process hardening first (no core dumps, not dumpable).
2. `clap` parses the arguments (`cli/args.rs`).
3. `cli/paths.rs` reports missing input files and target directories before anything is asked or computed.
4. Secrets are read: hidden prompt, `--passphrase-stdin` or `--passphrase-file` – never arguments or
   environment variables.
5. The library does the work: unlock the key file, process the stream on the secret stack and heap, write to a
   temporary file, publish only after success, never overwrite unasked.
6. Output as text (`inspect` also as JSON) with [stable exit codes](docs/KEYS.md#exit-codes).

### Trust boundaries

```mermaid
flowchart LR
    subgraph untrusted["Untrusted input"]
        data["age and OpenPGP files, signatures"]
        keys["key files, certificates, recipients"]
        args["arguments, paths"]
    end
    subgraph process["pqkeep process"]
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
| Elevation of privilege | exploit in a parser | no `unsafe` outside `secretrun`, fuzzing; on servers limits set by systemd |

Full threat model: [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md); CI and release:
[`docs/DEVELOPMENT.md`](docs/DEVELOPMENT.md#ci-and-release-security).

### Rules that must hold when you change code

- **Crate boundaries:** dependencies only point downwards, and `secretrun` knows nothing about PQKeep
  (`scripts/check_crates.py`, runs in the CI).
- **No `unsafe`** outside `secretrun` (same check), no `unwrap`/`expect` in production code.
- **Other crates** get secrets only inside `secretrun::run`. `scripts/check_secret_calls.py` (runs in the CI) lists
  every function that uses them elsewhere, with the reason.
- **Secrets** only in the secret types (`crates/secretrun/src/secret*.rs`); never in `Debug`, errors, logs,
  arguments or environment variables.
- **New system call?** Check that the systemd unit in [`docs/INSTALL.md`](docs/INSTALL.md#servers)
  still allows it.
- **Key file format:** readers have upper limits and reject unknown versions; every change needs maintainer
  approval.
- **Output** is atomic and never overwrites unasked (`fsutil.rs`, `io/output.rs`).
- **Limits:** production files ≤ 300 lines, functions ≤ 50, test files ≤ 400 (`scripts/check_limits.sh`);
  comments in English.
