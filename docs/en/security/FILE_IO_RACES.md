# File I/O races (#338)

**English** | [Deutsch](../../de/security/FILE_IO_RACES.md)

**Historical snapshot:** 2026-11-27, PR 1 (threat model and tests before the fixes below). Implementation in PR 2–5 in the
approved order: publication Linux → Windows → sources → leftovers.

**Threat model:** a *trusted* directory is written only by the user (races are robustness, not
attack surface); in a *foreign-writable* directory another local user or process may create,
delete and rename in the source or target directory (shared, synced or exchange folders). Root or
administrator is out of scope. Goals: (1) never read and encrypt anything but the checked source,
(2) never overwrite or replace a foreign target, (3) never write outside the chosen path, (4) never
unverified plaintext under the target name, (5) ideally no named plaintext leftover after a kill.

**State at PR 1 (before fixes):** temporary outputs use `create_new` (O_EXCL, no symlink following), random
names, Linux 0600/0700 – holds. File targets are published via a hard link that fails if the name
exists – holds, atomic (test enforced). **Gaps:** the fallback without hard links (e.g. FAT) and
directory publication are check-then-`rename`, which replaces a target created in between (POSIX
`rename` replaces an empty directory) – goal (2); sources are checked with `symlink_metadata`
during the walk but opened later with `File::open`, which follows symlinks – a symlink swapped in
between makes PQKeep encrypt another file readable by the user – goal (1); parent directories are
handled by path, not by directory handles; a named temporary file may remain after a kill (audit
#335, L1). The first three gaps were already documented in [FILE_FORMAT.md](../reference/FILE_FORMAT.md).
Further steps after creating the temporary output also use paths instead of handles – an **open
risk** in foreign-writable target directories without the sticky bit (replacement of the temporary
output; pointed out in the review of #357), fixed with priority; until then use trusted target
directories only (owner-only or sticky). `src/files/race_tests.rs` reproduces them deterministically via test checkpoints
(`cfg(test)` only, no productive hook); the gap tests are `#[ignore]` until PR 2 or PR 4 fixes them.

**Status:** on Linux the replacement of the temporary output (GHSA-9vh5-2vch-2r68) is fixed, and
directory and fallback replacement are fixed where the file system supports
`renameat2(RENAME_NOREPLACE)` – handle-based output (directories opened
without following symlinks, owner/0700 checked, written via `/proc/self/fd/N`; files linked via the
open descriptor), publication without replacing (`renameat2(RENAME_NOREPLACE)`) and device/inode
verification, also for key and factor files; on **Windows** the output is opened without delete
sharing (others cannot rename it), temporary directories get a protected access list (owner,
SYSTEM) with an owner check after opening (only on volumes with access lists; FAT has neither
rights nor junctions), publication/overwrite go via the handle and identity is
volume + file index. Since PR 4 sources are protected too on Linux and Windows (identity recorded during the walk, directories listed via their handle, files opened without following and checked for identity and size); no race test is ignored any more.
**Fixed by #338 PR 1:** the three races confirmed in the overall review (#405). On Linux, named
staging files (key files, factor files, the file fallback without `O_TMPFILE`) and replacing an
existing key file are refused with "target directory writable by other accounts" before the
affected file is staged or replaced (an in-place rekey may already have written its backup), if the target directory is foreign-writable: owned by another account (not root), or –
without the sticky bit – writable by others, by a group other than the user's own private group, or
with an access ACL whose mask grants write (so own `0775` directories with umask 0002 and without
such an ACL stay usable).
Limit: another account that shares the user's primary group (same GID) is not detected – do not
rely on group-writable directories in that setup. A temporary directory for decrypting a
folder is only adopted if it is empty (checked via the opened descriptor), and cleanup empties it
via its own descriptor and then removes it only if empty; without `/proc/self/fd` folder output is
refused in foreign-writable directories. On Windows, cleanup after a failure deletes the staging file via its
handle, and a temporary directory is emptied while its handle is held. Tests:
`src/envelope/io_race_338_tests.rs`, `src/files/race_338_tests.rs`,
`src/envelope/io_windows_338_tests.rs`.

**Fixed by #338 PR 2:** on Linux file systems that reject `renameat2(RENAME_NOREPLACE)` (`EINVAL`/
`ENOSYS`, e.g. FAT), the "check, then rename" fallback of `rename_noreplace` (file fallback and
directory publication) is used only in directories where no other account can create entries – the
sticky bit is no exemption here, since it protects existing entries but not free names; elsewhere it
is refused before anything is published. On vfat, hard links fail with `EPERM` instead of "unsupported";
that is now treated as "no hard links", so the guarded fallback applies – before, every output on a
FAT medium failed with "permission denied". Rekey stays strict (no fallback). Tests:
`src/files/race_338_fallback_tests.rs` (test switches for "no `RENAME_NOREPLACE`" and "hard links like
vfat"); checked on a real FAT image (owner-only mount works, world-writable mount is refused).

Since FAT outputs work again, permissions come from the mount options (`fmask`/`dmask`), not from
`0600`/`0700`. Secret outputs – plaintext from file, stream and directory archives (including the
original name), key files, rekey outputs and backups, factor files – therefore check the created
object on its open handle before anything secret is written and are refused if other accounts could
read or enter it (review #440). Ciphertext, public keys and signatures stay allowed. Tests:
`src/files/race_338_fat_mask_tests.rs` (test switch for FAT masks); checked on a real FAT image
with `fmask`/`dmask` 022 (refused, no leftovers, encryption still works) and `umask=077` (works). Windows has no such check: FAT
there has no permissions at all, unchanged from before.

**Fixed by #338 PR 3:** sources are recorded from one observation each (kind, identity and length
from one `lstat`/`fstatat` on Unix, one handle without following reparse points on Windows); the
directory identity recorded for a selected directory is also the one its listing is checked
against, so a directory swapped in between gives `source_changed`. Factor and passphrase files open
a reparse point itself on Windows and refuse it; a link is "not a regular file" on both platforms
(on Windows 11 the OS blocked some links by itself, but PQKeep no longer relies on that). A
directory restored under its original name never replaces a target created in between – on Linux
via `renameat2(RENAME_NOREPLACE)`, on Windows the rename refuses existing directories (checked by
test). Systems other than Linux and Windows no longer build (#404), so the name-based paths and the
FIFO case there are gone. Tests: `src/files/race_338_sources_tests.rs`,
`src/cli/unattended_tests.rs` (`open_refuses_a_link_without_following_it`).

**Fixed by #338 PR 4 (CLI helpers):** leftovers of earlier runs are bound to their identity when
found (`files::Leftover`) and removed only if the same object is still under the name – on Linux
only in directories that are not foreign-writable, directory content via the handle; on Windows via
a handle without delete sharing. The Thunar backup is created with `create_new` and never follows a
link at the backup name. The desktop integration (Linux) and the Windows manifest write via their
own random temporary name and leave a concurrent run's temporary file alone. Tests:
`src/cli/temps_tests.rs` (`removal_is_bound_to_the_inspected_leftover`),
`src/cli/integrate/thunar_tests.rs`, `src/cli/integrate/linux_tests.rs`,
`src/cli/integrate/windows_tests.rs`.

**Status:** all four parts of #338 are merged; nothing of #338 remains open.

**Remaining limits:** no protection against other processes running under your own account, nor
against root or an administrator; secret outputs on Windows still inherit the target directory's
access list (#412).
**Planned remedy:** PR 2 Linux – unnamed `O_TMPFILE` outputs published with `linkat` (fails if the
target exists; `AT_EMPTY_PATH` first, else `/proc/self/fd`), directories via
`renameat2(RENAME_NOREPLACE)`, fallback to today's path only where the file system cannot – never
weaker than today; PR 3 Windows – delete-pending file, handle-based rename without replace; PR 4
sources – `O_NOFOLLOW` + `fstat` matching device/inode/size, walking via directory handles,
Windows: reject reparse points, compare file IDs; PR 5 leftovers (done) – after a successful
operation the command line looks next to the target for leftovers of earlier runs
(`.<target>.tmp-<16|32 hex>`, no symlink, own user on Unix, older than ten minutes, for directories
every entry inside as well – running operations stay untouched; with `--original-name` also next to
the container name, for random names any earlier random name; paths escaped); interactively a question follows (default no), with `--batch` or
without a terminal only a notice on stderr; the context menu asks in a dialog (default no). Nothing
is removed without consent. Remaining: power loss –
plaintext blocks may physically remain; full-disk encryption recommended.
