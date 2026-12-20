# Issue #478: hybrid age file profile – implementation notes

User documentation: [AGE.md](../user/AGE.md). This note records the provider decisions.

- **Provider:** age 0.13.0 / age-core 0.13.0 from crates.io (archive SHA-256 pinned in
  `vendor/upstream-archives.json`). The vendored copies are the original bytes plus one documented
  patch per package (`vendor/patches/issue-478/*.patch`), checksum-verified by `scripts/check_vendor.py`.
  `scripts/vendor_age_tests.py` rebuilds original + patch in CI, checks it equals the vendored copy and
  runs the full upstream test suite including the C2SP test kit (rule 12).
- **Patch concerns:** in-place stream buffers; no i18n (stable message IDs, no fluent stack); scrypt and
  P-256 tag recipients behind features that PQKeep leaves off, hpke without `nistp` (no NIST curves);
  cookie-factory without async; header write keeps the I/O error kind; `pq::Identity::from_seed` /
  `write_seed` and `pq::Recipient::from_bytes` / `to_bytes` for the key container. Normal dependencies:
  124 before, 145 after (204 with the unpatched provider).
- **Keys:** `KeyAlgorithm::AgeHybrid` (`AGE-MLKEM768X25519`) stores the 32-byte X-Wing seed in the
  existing container; the public key is the 1216-byte X-Wing key. No plaintext identity files.
- **Upstream tests:** the vendored copy contains no test modules (`scripts/age_strip_tests.py`); their
  fixed vectors and published test keys would otherwise be code-scanning findings. CI runs the
  complete upstream suite on original + functional patch and requires that stripping the test modules
  yields the vendored copy byte for byte. Only the SSH parser (PEM header patterns, module disabled) is
  allow-listed in `.gitleaks.toml`.
- **Open:** Go age interop in CI, mutation area for `age_io.rs`/`age_key.rs`, independent review.
