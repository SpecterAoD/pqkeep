# File I/O races (#338)

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:1cb455e86acdcf2e1b17321b641faf69149f4c2141204fec59ca73a84e150145 -->

**English** | [Deutsch](../../de/security/FILE_IO_RACES.md)

## #338 working patch: acceptance pending

On Linux, output preparation holds the chosen parent open. Unnamed files are linked from the open descriptor. A named temporary file must be private and owned by the effective user. Named staging requires a user- or root-owned parent that other accounts cannot write, or a sticky parent with hard-link protection for no-replace operations. Explicit replacement refuses shared parents. Missing atomic no-replace support, policy denial and ambiguous permission errors do not permit a check-then-rename. An unprotected shared parent can still receive an unnamed file by descriptor if the kernel permits it.

At baseline `d62ffa1`, unprivileged x86_64 Linux controls on XFS exercised both descriptor-link routes and atomic directory rename; the encrypted workspace mount refused unnamed files and supported atomic directory rename. The working patch passed the Linux race selection on XFS. File selection checks type, identity and length; writes to the same inode are not a content snapshot.

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:c5be226089b8f65f5efc3539e18f139c7a74166229c35a645041a209bae38c14 -->

Additional Linux x86_64 checks: With an empty mount over `/proc` in a private mount namespace, an unprivileged CLI encryption returned Unsupported and left no output or staging entry. The positive control published successfully on XFS. An injected seven-case matrix verified that permission, quota, space, and I/O errors cannot enter named rename fallback, and that strict publication rejects unsupported links. Ordinary publication refused when the injected atomic rename capability was unavailable. These injected results are distinct from filesystem capability measurements.

**Compatibility:** the affected Windows output paths currently refuse before named staging. Windows namespace, termination and different-account plaintext protection (#412), Linux aarch64, and combined Landlock/seccomp remain unverified. No Windows parity or release acceptance is claimed. Use directories writable only by your account. Named residue is possible after process death; use LUKS or BitLocker for physical persistence. The following sections describe earlier revisions.

<!-- /coderabbit-ai-generated:v1 -->


<!-- /coderabbit-ai-generated:v1 -->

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
**Still open** (#338, P0):
- further races confirmed in the overall review (#405);
- Linux: on file systems that reject `renameat2(RENAME_NOREPLACE)` (`EINVAL`/`ENOSYS`, e.g. FAT),
  file fallback and directory publication still check the name and then rename (`rename_noreplace`);
- other systems than Linux and Windows: directory publication is name-based, source directories are
  listed by path and source files are opened following symlinks. These targets are unsupported and
  are to refuse to build (#404).

Until #338 is closed, use target and source directories that only your own account can write
(not shared, not sticky-bit directories). This does not protect against other processes running
under your own account, nor against root or an administrator.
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
