# File I/O races (#338)

> **Note (0.2.0):** PQKeep supports Linux only. Windows and desktop parts described here (context menu, dialogs, menu, `pqkeepw`) are frozen until after 1.0 and kept in the branch `archive/windows-desktop` ([ADR Linux server first](../development/ADR_LINUX_SERVER_FIRST.md)).

**English** | [Deutsch](../../de/security/FILE_IO_RACES.md)

**Status (2026-12-11):** all four parts of #338 are merged (#434, #440, #445, #447). Earlier
groundwork: race tests and threat model (#357), handle-based output on Linux and Windows (#358,
#361, #362, fixed GHSA-9vh5-2vch-2r68 in beta.6/beta.7), race-safe sources and leftover detection
(#365, #366). The races confirmed in the full review #405 are tracked as GHSA-6j9f-7455-2j72.

## Threat model

A *trusted* directory is written only by the user; races there are robustness, not attack surface.
In a *foreign-writable* directory another local account may create, delete and rename entries in
the source or target directory (shared, synced or exchange folders). Root, an administrator and
other processes running under the user's own account are out of scope.

Goals: (1) never read and encrypt anything but the checked source; (2) never overwrite or replace a
foreign target; (3) never write outside the chosen path; (4) never publish unverified plaintext under
the target name; (5) no named plaintext leftover after a kill where the file system allows it;
(6) clean up only own objects; (7) secret outputs only where other accounts cannot read them.

## Output (targets)

- **Linux:** file and stream targets are unnamed (`O_TMPFILE`) and published with `linkat` via the
  open descriptor, which fails if the target exists. Directories are written via their descriptor
  (`/proc/self/fd/N`) and published with `renameat2(RENAME_NOREPLACE)`. Every publication is checked
  against device and inode.
- **Named staging** (key and factor files, file fallback without `O_TMPFILE`) and replacing a key
  file happen only in directories that are not foreign-writable: owned by the user or root and –
  without the sticky bit – not writable by others, by a group other than the user's private group,
  or through an access ACL (`fs_policy`). Otherwise the operation is refused before anything is
  written ("target directory writable by other accounts").
- **Without `RENAME_NOREPLACE`** (e.g. FAT): "check, then rename" is used only where no other
  account can create entries – sticky directories included. On vfat, `EPERM` from a hard link counts
  as "no hard links". Rekey stays strict (no fallback).
- **Windows:** outputs are opened without delete sharing, so nobody can rename or replace them while
  open; temporary directories get a protected access list (owner, SYSTEM) and an owner check on
  volumes with access lists; publication, overwrite and cleanup go via the handle; identity is
  volume and file index. FAT32 can change that index during a handle-based rename: the checks
  before publication use the recorded identity, while the check after publication compares the
  target with the same live handle's current identity. Archive subdirectories, including the root
  restored under `--original-name`, receive their own protected ACL when created.
- **Cleanup** after a failure removes only the own object (descriptor or handle bound); a foreign
  entry under the temporary name is never touched.

## Secret outputs and permissions

Plaintext (file, stream and directory archives, also under the original name), key files, rekey
outputs and backups, and factor files check the created object on its handle before anything secret
is written. On Linux they are refused (`readable_by_others`) where other accounts could read or enter
them, e.g. on FAT mounted with `fmask`/`dmask` 022; mount such media with `umask=077`. Ciphertext,
public keys and signatures are not affected. On Windows, secret files are created with a protected
ACL granting full access only to the owner and SYSTEM; the ACL is checked on the new handle before
any secret byte is written. They do not inherit permissions from the target directory. Volumes
without persistent ACLs are refused unless the caller explicitly enables
`files::allow_unprotected_target(true)` for the current thread. On a volume with persistent ACLs, a
new file whose owner or DACL does not match is always refused; the opt-in does not apply there. Linux likewise refuses outputs
whose actual mode permits other accounts unless that opt-in is set. This is a library decision;
with opt-in, every local account and anyone holding the medium may read the output. The caller
must restore the previous opt-in state after the operation. The CLI refuses by default with exit
code 8; an interactive terminal or context menu asks with No preselected, while batch and JSON
require `--allow-unprotected-target`. Automatic retry is limited to commands with a single secret
output; multi-output and rekey invocations require the explicit option to avoid repeating an
operation after an earlier output or backup was published. Windows secret directory staging also
checks the volume before writing archive members. Reading a factor file with open permissions follows the same rule: refused unless the opt-in is set;
its owner must still be the calling user or root (Windows: own account, SYSTEM or Administrators; the access list is evaluated like the mode bits, #129). An OS query error is never overridden by opt-in.

## Sources

Each source is recorded from one observation (kind, identity, length: one `lstat`/`fstatat` on Unix,
one handle without following reparse points on Windows). Directories are opened without following
links, compared with the recorded identity and listed via their handle; the identity recorded for a
selected directory is the one its listing is checked against. Files are opened without following
links and must be regular files with the recorded identity and size. Any mismatch aborts with
`source_changed` and no output. Factor and passphrase files refuse a link on Linux and Windows.

After an archive entry or a source file has been read, size, `mtime` and `ctime` of the open file must be the same as
before reading (#397); otherwise a concurrent change of equal length would yield a valid archive
with mixed content. Limits: a change within one timestamp tick of the kernel or via `mmap` before
write-back is not noticed; a mere permission or link change during reading also aborts. Encrypting
with age or OpenPGP and OpenPGP signing have the same check. A consistent backup of files in active use needs a snapshot.

Encrypted input (`decrypt`, `check`, `list`, `inspect`) may be reached through a link but must be a
regular file; a named pipe or device is refused instead of waiting for a writer (#397). Key files,
public keys and the data for `sign`/`verify` may still be pipes; there the user waits for the writer.

## Leftovers and CLI helpers

After a successful operation the command line looks for leftovers of earlier runs next to the target
(`.<target>.tmp-<16|32 hex>`, no link, own account, older than ten minutes including every
entry of a directory). Interactively it asks (default no), in batch mode it only reports. Removal is
bound to the inspected object (`files::Leftover`): on Linux only in directories that are not
foreign-writable, directory content via the handle; on Windows via a handle without delete sharing.
Ownership is checked on the bound handle when finding and again before removal (#465): Linux UID =
effective UID; Windows owner SID = token user or the process's default owner (Administrators only
for an elevated run). Root, SYSTEM and Administrators otherwise do not count as own; FAT has no
provable owner, so leftovers there are never offered.
The Thunar backup is created exclusively and never follows a link; the Linux desktop integration and
the Windows manifest use their own random temporary names.

## Platforms

Only Linux (x86_64, aarch64) and Windows (x86_64) are supported; other targets refuse to build
(#404).

## Native file-system checks (#459)

Manual native runs with synthetic data (December 2026; Linux Mint 22 with kernel 7.0 and the full
sandbox; Windows 11). Exit codes of `decrypt`/`factor` without / with `--allow-unprotected-target`:

| File system | Result |
|---|---|
| vfat, exFAT on Linux (`fmask=022`) | 8 / 0; a consented factor file is readable only with the opt-in; a second account can read consented output |
| vfat, exFAT, ntfs-3g on Linux (`umask=077`) | 0; outputs `0600`/`0700`, a second account is refused |
| ntfs-3g without permission options; ntfs3 mount root | refused as foreign-writable (#338, exit 1); the opt-in does not override this. ntfs3 ignores `umask`/`fmask`/`dmask` for new entries (kernel 6.8 and 7.0); a private subdirectory (`mkdir -m 700`) works |
| CIFS (Linux client, Synology share) | default `0755`: 8 / 0; `file_mode=0600,dir_mode=0700`: 0, a second local account is refused. Server-side share permissions are outside PQKeep's control |
| exFAT on Windows (VHDX) | 8 / 0; no ACLs |
| NTFS on Windows (VHDX) and an SMB share `\\localhost\…` on NTFS | 0; owner and SYSTEM only; a second account is refused over SMB and locally |

Since #129 Windows checks owner and access list when reading factor, passphrase and key files (key files: warning only, as on Linux).

## Remaining limits

- Processes under the user's own account, root and administrators are out of scope.
- Windows: NTFS access was checked with a second standard account; refusal and explicit opt-in were
  tested on a real FAT32 SD card with synthetic data, exFAT and SMB as listed above. A volume claiming
  persistent ACL support but not enforcing it cannot be proven safe from that flag alone.
- Linux ext4, tmpfs, vfat, exFAT, ntfs3, ntfs-3g and CIFS are checked natively (image files and a network
  share, see above); physical removable media were not used.
- A user sharing the primary group (same GID) with another account is not detected as foreign.
- Power loss: plaintext blocks may physically remain on disk; full-disk encryption is recommended.

## Tests

Deterministic checkpoints (`cfg(test)` only, no production hook): `src/files/race_tests.rs`,
`src/files/race_source_tests.rs`, `src/files/race_338_tests.rs`,
`src/files/race_338_fallback_tests.rs`, `src/files/race_338_fat_mask_tests.rs`,
`src/files/output_412_tests.rs`, `platform/pqkeep-platform/src/windows_private_file_tests.rs`,
`src/files/race_338_sources_tests.rs`, `src/files/files_397_tests.rs`, `tests/files_fifo.rs`, `src/envelope/io_race_338_tests.rs`,
`src/envelope/io_windows_338_tests.rs`, `src/cli/temps_tests.rs`, `src/cli/unattended_tests.rs`,
`src/cli/integrate/thunar_tests.rs`, `src/cli/integrate/linux_tests.rs`,
`src/cli/integrate/windows_tests.rs`, `tests/integrity_kill.rs`. Red-before/green-after evidence and
mutation runs are recorded in the evidence matrix (QA1-FS-008, QA1-CLAIM-002).
The native FAT32 red/green observations, including publication and rekey, are recorded in
[issue #412](https://github.com/SpecterAoD/pqkeep/issues/412#issuecomment-7670837605).
