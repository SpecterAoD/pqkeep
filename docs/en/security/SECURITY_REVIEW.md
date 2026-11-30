# Security self-review

**English** | [Deutsch](../../de/security/SECURITY_REVIEW.md)

Self-review before `v0.1.0-beta.1` (SPEC step 7), 2026-11-07. **Not an external audit** – it
documents what the maintainer (with AI assistance) checked, how, and the result.

**Result:** no open security-relevant findings. Deferred by decision: optional second factor (issues
#39–#41, would change the file format right before the beta) and a hybrid scheme (issue #56,
rationale in `CRYPTO.md`); TLS is provided via a reverse proxy instead of rustls.

**Checked:** secrets in output and errors (only intended output: `pqkeep passphrase` prints the
generated passphrase); no `Debug`/`Clone` on secret types; no `unsafe`; no `unwrap`/`expect`/`panic` in
production code; all 46 indexing/slicing sites that process external input reviewed with additional
clippy lints – all bounded; limits for paths, files, metadata, passphrases, Argon2id and the API;
dependencies (121 crates, `cargo deny` and `cargo audit` clean, only duplicate `syn`, build time only);
fuzzing with 8 property-based targets (no findings so far, weekly runs); CodeQL (24 former alerts
reviewed as false positives, 0 open); gitleaks and GitHub secret scanning (no findings); binary
hardening checked in CI and release.

**SPEC 5b measures:** implemented except the deferred second factor and hybrid scheme; TLS via
reverse proxy; backup and rotation in [`KEY_MANAGEMENT.md`](../user/KEY_MANAGEMENT.md).

**Known limitations:** no external audit, not FIPS 140 validated, 0.x crypto crates, non-zeroable
buffers in third-party crates, no sandbox/ACL on Windows, visible file size, no proven bit-for-bit
reproducible builds.
