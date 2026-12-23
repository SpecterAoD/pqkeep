# Security self-review

> **Note (0.2.0):** PQKeep supports Linux only. Windows and desktop parts described here (context menu, dialogs, menu, `pqkeepw`) are frozen until after 1.0 and kept in the branch `archive/windows-desktop` ([ADR Linux server first](../development/ADR_LINUX_SERVER_FIRST.md)).

**English** | [Deutsch](../../de/security/SECURITY_REVIEW.md)

Self-review before `v0.1.0-beta.1` (SPEC step 7), as of 2026-11-07, commit base `main` after step 6.
**Not an external audit** – this report documents what the maintainer (with AI assistance) checked,
how, and the result. It does not replace an independent review.

This is a snapshot taken before the first beta. Later developments, for example the optional second
factor (since beta.3), are recorded in the [changelog](../../../CHANGELOG.md).

## Result in brief

No open findings with security relevance. Two measures from SPEC 5b were deliberately deferred to
later updates (second factor, hybrid scheme), one was replaced by a documented alternative (TLS via a
reverse proxy instead of rustls). Known limitations are listed below and in
[`THREAT_MODEL.md`](../reference/THREAT_MODEL.md).

## Checks

| # | Check | Method | Result |
|---|---|---|---|
| 1 | Secrets in output and error messages | Searched all `print!`/`eprintln!`/`format!`/`write!` that touch secrets; checked the `Error` type (fixed field names only, no values, no paths) | The only output of a secret: `pqkeep passphrase` prints the **generated** passphrase to stdout – intended and documented. The API never returns inputs (tests exist). |
| 2 | Secret types without `Debug`/`Clone`/`Display` | Searched for `derive` on `SecretBytes`, `Passphrase`, `StrongPassphrase`, `UnlockedKey` | No derives; zeroing on drop (type-level tests since step 1). |
| 3 | `unsafe` in own code | `#![forbid(unsafe_code)]` in library and binary, search | None. |
| 4 | `unwrap`/`expect`/`panic`/`todo`/`unreachable` in production code | clippy (`deny`), search | None (only hit: a documentation example that deliberately does not compile). |
| 5 | Possible crashes through indexing/slicing | clippy once with `indexing_slicing`, `string_slice`, `arithmetic_side_effects`, `as_conversions` as an aid; all 46 index/slice sites that process external input reviewed (archive, streaming, paths, hex, timestamps, passphrase check) | All bounded: length checked before access, read sizes ≤ buffer, byte offsets on character boundaries (lowercasing via the first character of `to_lowercase`, same length of the lists). Overflows abort in release because of `overflow-checks` instead of producing wrong values. |
| 6 | Limits | Reviewed the constants | Paths (255 B per component, 4096 B, depth 64, 10⁶ entries), key file 64 KiB, API body 64 KiB, metadata 128/64 characters, passphrase 16–1024 characters (input ≤ 4096), Argon2id 64 MiB–1 GiB / 3–10 iterations / ≤ 16 threads, salt 16–64 B, API: connections, rate limit, lockout, Argon2 budget. |
| 7 | Dependencies | `cargo tree`, `cargo deny check`, `cargo audit` | 121 crates (default features, Linux). `cargo deny`: advisories, licenses, sources ok. `cargo audit`: no findings. Only duplicate version: `syn` (build time only). Weekly audit in CI. |
| 8 | Fuzzing (SPEC 5b) | cargo-fuzz, 8 targets with property checks (parser round trips, tamper detection in the streaming AEAD, path rules, passphrase check, REST API) | First runs per target without findings; weekly run of 10 min each (`.github/workflows/fuzz.yml`). |
| 9 | Static analysis | CodeQL (Rust, Python, Actions) | 24 earlier alerts reviewed: all false positives (test vectors, zero-initialised buffers before filling, static hint texts); tests and fuzz targets are excluded from the analysis. 0 open alerts. |
| 10 | Secret scan | gitleaks over the whole history (CI), GitHub secret scanning + push protection | No findings. |
| 11 | Binary hardening | `scripts/check_binary.py` in CI and release | Linux: PIE, full RELRO, NX. Windows: ASLR (high entropy), DEP, Control Flow Guard. |

## Measures from SPEC 5b

| Measure | Status |
|---|---|
| NFKC normalisation of the passphrase | ✅ implemented, tests on Windows/Linux |
| Optional second factor (pepper/key file) | ⏳ **deferred** to an update (issues #39–#41): it would change the file format shortly before the beta |
| Downgrade protection | ✅ format version and KDF lower bounds are checked on load |
| Check file permissions on load | ✅ Linux: warning for files readable by group/others; Windows: no own ACL (documented gap) |
| No clipboard, no history | ✅ passphrase never as an argument, never on the clipboard, hidden input |
| Core dumps and swap | ✅ memory locking, core dump block (Linux), zeroing (best effort) – [`MEMORY_HARDENING.md`](../reference/MEMORY_HARDENING.md) |
| Compiler/linker hardening | ✅ `overflow-checks`, LTO, `codegen-units = 1`, `strip`, `panic = "abort"`, CFG |
| Supply chain | ✅ cargo-deny, weekly audit, pinned actions, Dependabot, signed commits/tags, attestation, Sigstore, SBOM |
| Fuzzing | ✅ since step 7 (see above) |
| API: TLS, token hash, lockout, headers, no CORS | ✅ except TLS; **TLS deliberately via a reverse proxy** instead of rustls (rationale: [`CRYPTO.md`](../reference/CRYPTO.md), [`API.md`](https://github.com/SpecterAoD/pqkeep/blob/archive-full-scope-2026-12/docs/en/user/API.md)) |
| Backup and rotation | ✅ [`KEY_MANAGEMENT.md`](../user/KEY_MANAGEMENT.md) |
| Evaluate a hybrid scheme | ⏳ **deliberately not** in the beta, rationale in [`CRYPTO.md`](../reference/CRYPTO.md); re-evaluation in issue #56 |

## Known limitations (selection)

- No external audit; libraries not FIPS 140 validated; `ml-kem`/`ml-dsa` are 0.x versions.
- Buffers of serde_json, hyper/axum and dialoguer cannot be zeroed.
- Windows: no sandbox, no own ACL, no administrator warning, error reports (WER) cannot be disabled.
- File encryption: size visible, timestamps/permissions not carried over, TOCTOU when reading the source.
- Bit-for-bit reproducibility of the builds is a goal but not demonstrated.
