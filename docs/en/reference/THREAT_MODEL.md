# Threat model

This page says what PQKeep protects against and what it does not. Which statement is implemented,
tested or still open is recorded in the [attack matrix](../security/ATTACK_TEST_MATRIX.md) and the
[evidence matrix](../security/EVIDENCE_MATRIX.md).

## Goals

Confidentiality and integrity of

- stored private keys, against an attacker who obtains the key file, and
- age and OpenPGP files written by PQKeep, against an attacker who can read or change them,

also against future quantum computers ("harvest now, decrypt later").

## In scope

| Threat | Answer |
|---|---|
| Guessing the passphrase offline | Argon2id, rules for new passphrases, generator |
| Tampered key file | whole header authenticated, strict parser, no downgrade, public key re-derived and compared |
| Tampered age or OpenPGP input | OpenPGP pre-filter before the parser, no output before the authenticated end, nothing is overwritten |
| Malformed input | size limits, validation, property tests, fuzzing |
| A bug in PQKeep or a library is exploited | made less likely by `unsafe` only in the hardening library, strict parsers and fuzzing; **not confined** by PQKeep itself, see [Limits](#limits) |
| Secrets in swap, dumps or freed memory | locked memory, `memfd_secret`, no core dumps, wiping ([MEMORY_HARDENING.md](MEMORY_HARDENING.md)) |
| Another process of the same account reads the memory | `PR_SET_DUMPABLE=0`, verified at start |
| Files swapped while reading or writing | [FILE_IO_RACES.md](../security/FILE_IO_RACES.md) |
| Supply chain | locked dependencies, `cargo-deny`, weekly audit, signed commits and releases ([CI_SECURITY.md](../security/CI_SECURITY.md)) |

If secret memory cannot be locked, PQKeep stops before it processes secrets.

## Visible despite encryption

Key file: name and other metadata, public key, algorithm, creation time. age and OpenPGP files: the
approximate size, and for OpenPGP the fingerprints of the recipient keys.

## Out of scope

- A compromised computer: malware, keyloggers, root.
- Hardware side channels.
- Secure deletion of originals and old copies.
- FIPS 140 validation. There has been no external audit yet.

## Limits

- **An exploited bug is not confined.** PQKeep has no sandbox of its own. Code running through a bug in a
  parser has all rights of the calling account: its files, programs and network. For servers the
  [systemd unit](../user/SERVER.md#example-database-backup) limits this; a call in a terminal has no such limit.
- **Old valid files stay valid.** Restoring an old key file or an old encrypted file is not detected;
  there is no trusted counter.
- **Re-encryption revokes nothing.** Old copies keep their old protection, also after `rekey`
  ([REKEY.md](../user/REKEY.md)).
- **Hard aborts.** `SIGKILL`, an abort or a power failure skips the cleanup in the process; temporary
  plaintext may remain on file systems without unnamed temporary files
  ([FAULT_RECOVERY.md](../security/FAULT_RECOVERY.md)).
- **Who a key belongs to** has to be checked over a second channel (fingerprint).
