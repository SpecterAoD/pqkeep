# age interoperability (hybrid `mlkem768x25519`)

`pqkeep age` reads and writes files in the [age](https://age-encryption.org) format for the
**hybrid post-quantum recipient `mlkem768x25519`** (ML-KEM-768 combined with X25519, the
same profile as the official age v1.4 and rage). See #478.

## Commands

```sh
pqkeep age keygen -n "Backup server" -o age.key.json   # new identity in a PQKeep key container
pqkeep age recipient age.key.json                       # show the recipient age1pq1… (asks for the passphrase)
pqkeep age encrypt backup.tar --recipient age1pq1… -o backup.tar.age
pqkeep age decrypt backup.tar.age -k age.key.json -o backup.tar
pqkeep age import --identity key.txt -n "Old key" -o age.key.json   # migrate an age-keygen identity
```

`keygen`, `import`, `recipient` and `decrypt` need the passphrase and accept `--passphrase-stdin` and the global `--passphrase-file`. Up to 64 recipients per file (`--recipient` repeatable).

## Protection

### No plaintext identities

The age identity is stored only in a **PQKeep key container**: passphrase with Argon2id, AES-256-GCM,
algorithm ID `AGE-MLKEM768X25519`. PQKeep never writes or reads a plaintext
identity file for decryption. `import` reads an existing plaintext identity once (owner-only file,
one identity, at most 4 KiB) into locked memory; delete the plaintext file afterwards.

### Authenticated output only

Decryption writes into a private temporary file and publishes it without overwriting only after the
age stream reached its authenticated end. A wrong key, tampering or truncation leaves no output
(exit code 3); write failures such as a full disk are reported as I/O errors (exit code 1), not as
exit code 3. An existing target is never overwritten.

### Locked memory

Key derivation, unwrapping and the stream run on a locked stack and in a locked heap scope; if
locking fails, nothing runs. Tests scan a fresh process for plaintext and seed bytes outside locked
memory after encryption, decryption and a late authentication failure.

## Limits

- Only `mlkem768x25519`. Classic X25519-only recipients, passphrase (scrypt) files, SSH keys,
  plugins and P-256 tag recipients are not supported; NIST curves are excluded from the build.
- Single regular files only; no armor, no directories, no streaming from standard input.
- The provider is age 0.13.0 with documented PQKeep patches (`vendor/patches/issue-478/`); its
  full upstream test suite, including the C2SP test kit, runs in CI against these patches.
- Interoperability with the official Go age v1.4.0 (pinned checksum) runs in CI in both directions
  for seven sizes up to 8 MiB (`scripts/age_interop_go.py`).
- No independent audit.

## Implementation notes (#478)

- **Provider:** age and age-core 0.13.0 from crates.io (archive SHA-256 pinned in `vendor/upstream-archives.json`). The
  vendored copies are the original bytes plus one documented patch per package, verified by `scripts/check_vendor.py`.
- **What the patches change:** in-place stream buffers; no i18n (stable message IDs, no fluent stack); scrypt and P-256
  tag recipients behind features that PQKeep leaves off; hpke without `nistp`; cookie-factory without async; header
  writing keeps the I/O error kind; `pq::Identity::from_seed` / `write_seed` and `pq::Recipient::from_bytes` /
  `to_bytes` for the key container.
- **Upstream tests:** the vendored copy contains no test modules (`scripts/age_strip_tests.py`), because their published
  test keys would be code-scanning findings. `scripts/vendor_age_tests.py` rebuilds original + patch in CI, runs the
  complete upstream suite and requires that stripping the test modules yields the vendored copy byte for byte. Only the
  SSH parser (PEM header patterns, module disabled) is allow-listed in `.gitleaks.toml`.
