# Threat model

This page says what PQKeep protects against and what it does not. Which statement is implemented,
tested or still open is recorded in the [evidence matrix](EVIDENCE.md).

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
| Files swapped while reading or writing | [File access](#file-access) |
| Supply chain | locked dependencies, `cargo-deny`, weekly audit, signed commits and releases ([CI security](DEVELOPMENT.md#ci-and-release-security)) |

If secret memory cannot be locked, PQKeep stops before it processes secrets.

## Visible despite encryption

Key file: name and other metadata, public key, algorithm, creation time. age and OpenPGP files: the
approximate size, and for OpenPGP the fingerprints of the recipient keys. The name of the source file is not stored in them.

PQKeep treats these data and all file names and paths as **public**: they are neither locked nor wiped, `inspect` and
error messages may show them, and paths given as arguments are visible to other accounts while PQKeep runs. Put nothing
confidential there. The header of a key file is authenticated, so a change is noticed when the
file is opened with its passphrase; `inspect` does not ask for it and shows the header unchecked. Secret are only
passphrases, private keys, keys derived from them and the content of the files.

## Out of scope

- A compromised computer: malware, keyloggers, root. What the system can make harder: [SYSTEM_HARDENING.md](SYSTEM_HARDENING.md).
- Hardware side channels.
- Secure deletion of originals and old copies.
- FIPS 140 validation. There has been no external audit yet.

## Limits

- **An exploited bug is not confined.** PQKeep has no sandbox of its own. Code running through a bug in a
  parser has all rights of the calling account: its files, programs and network. For servers the
  [systemd unit](INSTALL.md#example-database-backup) limits this; a call in a terminal has no such limit.
- **Old valid files stay valid.** Restoring an old key file or an old encrypted file is not detected;
  there is no trusted counter.
- **Re-encryption revokes nothing.** Old copies keep their old protection, also after `rekey`
  ([KEYS.md](KEYS.md#rekey)).
- **Hard aborts.** `SIGKILL`, an abort or a power failure skips the cleanup in the process; temporary
  plaintext may remain on file systems without unnamed temporary files
  ([fault tests](DEVELOPMENT.md#faults-and-crash-recovery)).
- **Who a key belongs to** has to be checked by the user ([KEYS.md](KEYS.md#looking-after-keys)).

## File access

Rules that keep reading and writing safe when other accounts can change a directory at the same time (#338).

### Attacker and goals

A *trusted* directory is written only by the user; races there are robustness, not attack surface.
In a *foreign-writable* directory another local account may create, delete and rename entries in
the source or target directory (shared, synced or exchange folders). Root and
other processes running under the user's own account are out of scope.

Goals: (1) never read and encrypt anything but the checked source; (2) never overwrite or replace a
foreign target; (3) never write outside the chosen path; (4) never publish unverified plaintext under
the target name; (5) no named plaintext leftover after a kill where the file system allows it;
(6) clean up only own objects; (7) secret outputs only where other accounts cannot read them.

### Output (targets)

- Files are unnamed (`O_TMPFILE`) and published with `linkat` via the open descriptor, which fails if
  the target exists. Every publication is checked against device and inode.
- **Named staging** (key files, fallback without `O_TMPFILE`) and replacing a key
  file happen only in directories that are not foreign-writable: owned by the user or root and –
  without the sticky bit – not writable by others, by a group other than the user's private group,
  or through an access ACL (`fs_policy`). Otherwise the operation is refused before anything is
  written ("target directory writable by other accounts").
- **Without `RENAME_NOREPLACE`** (e.g. FAT): "check, then rename" is used only where no other
  account can create entries – sticky directories included. On vfat, `EPERM` from a hard link counts
  as "no hard links". Rekey stays strict (no fallback).
- **Cleanup** after a failure removes only the own object (descriptor or handle bound); a foreign
  entry under the temporary name is never touched.

### Secret outputs and permissions

Decrypted files, key files, rekey outputs and backups check the created object on its handle before
anything secret is written. They are refused (`readable_by_others`) where other accounts could read
them, e.g. on FAT mounted with `fmask`/`dmask` 022; mount such media with `umask=077`. Ciphertext,
certificates and signatures are not affected.

Library callers can opt in with `io::allow_unprotected_target(true)` for the current thread and must
restore the previous state afterwards; then every local account and anyone holding the medium may read
the output. The CLI refuses with exit code 8. An interactive terminal asks with "No" preselected, batch
mode requires `--allow-unprotected-target`. Automatic retry is limited to commands with a single secret
output; rekey requires the explicit option to avoid repeating an operation.

### Sources

A source is recorded from one observation (kind, identity, length: one `lstat`), opened without
following links and must be a regular file with the recorded identity and size. Any mismatch aborts
with `source_changed` and no output. Passphrase files refuse a link.

After a source file has been read for age or OpenPGP encryption or for signing, size, `mtime` and
`ctime` of the open file must be the same as before reading (#397); otherwise a concurrent change of
equal length would yield a valid file with mixed content. Limits: a change within one timestamp tick of
the kernel or via `mmap` before write-back is not noticed; a mere permission or link change during
reading also aborts. A consistent backup of files in active use needs a snapshot.

Key files may be reached through a link but must be regular files; a named pipe or device is refused
instead of waiting for a writer (#397).

### Leftovers and CLI helpers

After a successful operation the command line looks for leftovers of earlier runs next to the target
(`.<target>.tmp-<16|32 hex>`, no link, own account, older than ten minutes). Interactively it asks (default no), in batch mode it only reports. Removal is
bound to the inspected object (`io::Leftover`) and happens only in directories that are not
foreign-writable. Ownership is checked on the bound handle when finding and again before removal
(#465): file UID = effective UID. Root otherwise does not count as own; FAT has no provable owner, so
leftovers there are never offered.

### File-system checks (#459)

Manual runs with synthetic data (December 2026; Linux Mint 22, kernel 7.0, before the sandbox was removed). Exit codes
without / with `--allow-unprotected-target`:

| File system | Result |
|---|---|
| vfat, exFAT on Linux (`fmask=022`) | 8 / 0; a second account can read consented output |
| vfat, exFAT, ntfs-3g on Linux (`umask=077`) | 0; outputs `0600`, a second account is refused |
| ntfs-3g without permission options; ntfs3 mount root | refused as foreign-writable (#338, exit 1); the opt-in does not override this. ntfs3 ignores `umask`/`fmask`/`dmask` for new entries (kernel 6.8 and 7.0); a private subdirectory (`mkdir -m 700`) works |
| CIFS (Linux client, Synology share) | default `0755`: 8 / 0; `file_mode=0600,dir_mode=0700`: 0, a second local account is refused. Server-side share permissions are outside PQKeep's control |

### Limits of file access

- Processes under the user's own account and root are out of scope.
- ext4, tmpfs, vfat, exFAT, ntfs3, ntfs-3g and CIFS are checked natively (image files and a network
  share); physical removable media were not used.
- A user sharing the primary group (same GID) with another account is not detected as foreign.
- Power loss: plaintext blocks may physically remain on disk; full-disk encryption is recommended.

### Tests of file access

Deterministic checkpoints (tests only, no production hook; the feature `test-support` refuses release builds):
`crates/pqkeep-container/src/io/*_tests.rs`, `crates/pqkeep-container/src/envelope/{io_race_338,io_owner,fault}_tests.rs`,
`crates/pqkeep-age/src/{age_io,fault,race}_tests.rs`,
`crates/pqkeep-cli/src/cli/{temps,unattended,unprotected_target}_tests.rs`, `crates/pqkeep-cli/tests/source_fifo.rs`,
`crates/pqkeep-cli/tests/cli_shared_dir.rs`, `crates/pqkeep-cli/tests/integrity_kill.rs`. Red-before/green-after evidence and mutation runs
are recorded in the evidence matrix (QA1-FS-008, QA1-CLAIM-002).
