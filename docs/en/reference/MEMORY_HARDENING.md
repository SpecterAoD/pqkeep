# Memory and process hardening

> **Note (0.2.0):** PQKeep supports Linux only. Windows and desktop parts described here (context menu, dialogs, menu, `pqkeepw`) are frozen until after 1.0 and kept in the branch `archive/windows-desktop` ([ADR Linux server first](../development/ADR_LINUX_SERVER_FIRST.md)).

**English** | [Deutsch](../../de/reference/MEMORY_HARDENING.md)

Secret memory locking is **mandatory**, with no unlocked fallback. Managed secret constructors
enforce it; this is not proof that every upstream copy is covered. See the open
[audit findings](../security/SECRET_LIFETIME_AUDIT.md). Application code retains
`forbid(unsafe_code)`; documented provider FFI prepares Windows working-set capacity.
System/compiler limits are distinct from the enforced lock policy. See [LOCKED_SECRETS](../security/LOCKED_SECRETS.md).

1. **Memory locking:** every `SecretBytes` buffer is locked on creation (`mlock`/`VirtualLock`), with a
   per-page reference counter so that releasing one secret never unlocks another on the same page.
   Release order: zero → unlock → free. Lock failure returns MemoryLock; no unlocked instance.
   Variable byte-buffer descriptors use stable SecretState locked before private population,
   including empty values. Reserve/lock directly there, then copy; new(Vec) retains the caller
   ownership boundary without payload copying or retroactive source protection. Drop destroys
   the buffer while locked, then wipes the entire former descriptor allocation before unlock.
   Reviewed char/offset/mask/span/list/u16 descriptors use the same owner contract via
   SecretWorkspace: reserve/default initialization inside the locked descriptor, with
   concrete drop markers. Other scalar/path/tree/output state and compiler/register
   copies remain separate boundaries.
   Argon2 blocks, HKDF/HMAC intermediates/state and explicit SecretBytes archive/STREAM buffers
   are locked; additional std/provider copies require separate remediation.
   Linux requires sufficient existing RLIMIT_MEMLOCK; the Debian package therefore grants only
   `/usr/bin/pqkeep` `CAP_IPC_LOCK` (memory locking, #325; permitted only, made effective at
   startup), tar.gz users set it once by hand
   (`docs/en/user/INSTALL.md`, "Locked memory"); without it a clear message names limit and remedy and the
   operation fails safely. Windows requests current-process working-set
   capacity and fails if denied; page locks, secret stack and heap region share one process-wide quota ledger
   (`pqkeep_platform::lock_quota`), so concurrent locks do not take the quota from each other (#456, tests
   `concurrent_*_at_the_same_time`, `lock_quota::tests`). Temporary provider stack/register copies remain outside this guarantee;
   open upstream-copy findings are not approved unlocked fallbacks. Hibernation can persist locked RAM. Recommendation: encrypted swap/page file,
   avoid hibernation or use full-disk encryption.
2. **Core dumps:** CLI startup, including `serve`, attempts `RLIMIT_CORE` = 0 and
   `PR_SET_DUMPABLE` = 0 on Linux, then reads both settings back. Failed setters,
   failed queries or missing confirmation cause exit before argument/dialog/password
   processing. `observe_process()` only queries the current policy; direct library/router
   callers own their process policy (audit A8). On Windows, harden_process() restricts the access
   lists of the own process and of all threads present at that time: the own account and OWNER
   RIGHTS may only wait, query limited information and terminate (threads: wait only), SYSTEM keeps
   full access; every list is read back and `not_dumpable` is true only after that check (#149). So
   another process of the same account can no longer read or write memory, duplicate handles, debug
   or dump PQKeep – the counterpart of `PR_SET_DUMPABLE`. Open: threads created later (Argon2/rayon
   lanes, tokio in `serve`) keep the default DACL, so their registers stay readable by the same
   account until #149 PR 1b (their memory is protected by the process DACL). Limit: an administrator with an enabled `SeDebugPrivilege` bypasses any
   access list (like root on Linux; e.g. an elevated OpenSSH session has it enabled). Windows dump
   policies remain externally managed. harden_process() also adds and verifies current-process
   WER NOHEAP while preserving existing flags; wer_heap_reporting_disabled reports only this
   partial mitigation. complete/core_dumps_disabled remain false on Windows.
   No registry or system change. `DumpType=0` selects a custom dump; LocalDumps operate independently
   of disabled WER. Review effective global/per-app/debugger policy for the actual deployment;
   do not edit the registry based on this note. See [Microsoft](https://learn.microsoft.com/en-us/windows/win32/wer/collecting-user-mode-dumps).
3. **Immediate zeroing:** managed secret types wipe on drop; the inventory identifies remaining
   copies outside them. Derived keys are released right
   after last use; intermediate copies are avoided or zeroed (seed parsing, shared secrets, passphrase
   character copies, generator buffers, exact-size NFKC buffer). The compiler may still copy values to
   registers or the stack; this cannot be fully prevented in safe Rust.
4. **Panic = abort (release):** no unwinding; destructors do not run, so secrets are not zeroed, but
   memory returns to the OS. Linux core dumps are suppressed only if process hardening succeeded;
   this does not protect Windows WER, swap or hibernation. Temporary plaintext may remain after
   abort/SIGKILL. The [attack matrix](../security/ATTACK_TEST_MATRIX.md) records these limits;
   ordinary cleanup tests do not prove crash/OOM recovery. Tests still unwind.
5. **Binary hardening:** CI checks the release binary for PIE, full RELRO and NX stack (Linux) and
   ASLR, DEP and Control Flow Guard (Windows). `strip` mostly reduces size; for open source it hardly
   hinders reverse engineering.

## Further protected paths

- **HKDF/HMAC and archive framing:** fixed HKDF/HMAC states and scratch as well as archive framing and
  entry records use `SecretWorkspace`: the inner buffer descriptor is locked stably before allocation
  and private population. Hash output, HKDF PRK and result are created directly in exactly sized
  `SecretBytes` through a checked mutable output view; there is no additional typed output `Vec` and no
  private copy-back. Concrete drop markers stay tied to reviewed payload types. No unlocked fallback.
- **Seeds:** fixed typed 32/64-byte caller seeds are used only as a checked borrowed view of
  pre-locked `SecretBytes`. The exact length is checked before construction; descriptor and payload are
  locked before any private copy. The payload was already locked; additional inner seed-`Vec`
  descriptors are gone. No unlocked substitute on failure.
- **Paths and normalisation:** internal path checks use fully pre-validated borrowed iterators instead
  of ordinary path-part reference lists. Normalised keys stay locked; public `validate()` results still
  belong to the caller. Source/output paths, tree/scalar metadata and stack/compiler copies remain open.
- **Terminal passwords:** on Linux they are read directly with `rustix` into locked `SecretBytes`; no
  buffered stdin reader or console key/escape `Vec` is involved in the private read path. On Windows,
  records, UTF-16 state and UTF-8 scratch are locked before the first read. The FFI selects an aligned,
  size-checked byte region without a reference transmute; the whole record including padding is wiped
  volatilely before safe byte access or return, also on error/unwind. No private record is returned by
  value. Mode control uses its own read/write handle; both handles are re-checked. Only a successful
  native read with exactly one record yields a borrowed initialised view; its exclusive guard borrow
  prevents overwriting; `EventType` is checked before the key union is read and ordinary fields are read
  safely. Native calls, union accesses and the volatile padding wipe remain justified.
- **Lock ranges:** fixed lock-range records replace the extra ordinary page-address list per range.
  Overflows refuse complete locks; partial locks are released precisely; own range fields are zeroised
  after release. The shared registry and temporary stack/compiler copies remain open, see the
  [partial plan](../security/archive/LOCK_RANGE_PLAN.md).

## Secret stack (#383)

`pqkeep-platform` has a feature `secret-stack` with `secret_stack::run(size_kib, f)`: it runs `f` on its own stack
(guard page below, locked against swapping, excluded from dumps), overwrites the whole stack afterwards. Linux keeps
one pooled stack per thread and uses `memfd_secret` memory (#480) with `psm::on_stack`; Windows creates a fiber with a committed, locked stack per call. A
panic in `f` is caught on the foreign stack and re-raised after switching back; an overflow ends abruptly at the guard
page. Measured depths and the recommended sizes are in `secret_stack::sizes`. Afterwards it clears the vector registers (#384, see below). Heap memory
used by the call is covered by the heap scope (below); not covered: kernel copies. It is wired in through `hardened::run` step by step under #382/#386 (AEAD since step 3) and only
where `tests/memory_residue.rs` and `tests/secret_stack.rs` stay green.

### `memfd_secret` for stack and heap scope (#480)

On Linux both regions are `memfd_secret` memory: their pages are removed from the kernel's direct map, so
`/proc/<pid>/mem` (also for root), `ptrace` and kernel read bugs through the direct map do not reach them
(tests `the_secret_stack_cannot_be_read_through_proc_self_mem`,
`the_region_cannot_be_read_through_proc_self_mem`; the residue scanner requires `EIO` for these regions).
They are never swapped, excluded from dumps and not inherited by a forked child. Registers and the
`SecretBytes` buffers including the Argon2id workspace are **not** covered; those stay `mlock`ed.

The kernel charges the memory per user against `RLIMIT_MEMLOCK`; `CAP_IPC_LOCK` does not lift this. The kernel
reports an exceeded quota only on first access (`SIGBUS`), so PQKeep probes every page inside the kernel
before use and returns `Error::MemoryLock` instead, without a signal handler and regardless of the caller's
signal mask (test `a_taken_quota_is_refused_while_the_caller_blocks_sigbus`). **Fail-closed:** without `memfd_secret` or quota nothing
runs. Only `--allow-without-secretmem` (library: `hardening::memlock::allow_without_secretmem`) permits
merely locked memory for that process, with a warning; if locking fails too, it still stops
(tests `tests/cli_secretmem_fallback.rs`, `the_locked_fallback_needs_explicit_permission`,
`the_fallback_never_returns_unlocked_memory`).

### Vector registers (#384)

`clear_regs::clear_vector_registers()` sets all vector registers to zero; `secret_stack::run` calls it on every exit,
also after a panic. `x86_64`: `vzeroall` (AVX) or `pxor` on xmm0–15; `aarch64`: `movi` on v0–v31; other architectures
refuse to build when this module is compiled (feature `secret-stack`, `compile_error!`; general build refusal: #404,
test `tests/test_unsupported_arch.py`; **unverified**: no mutation result, see QA1-CLAIM-001 in the
[evidence matrix](../security/EVIDENCE_MATRIX.md)). All registers are declared as clobbered, so the compiler saves and restores the
registers the ABI promises to the caller (Windows xmm6–15). Not covered: AVX-512 (zmm16–31, mask registers) and SVE.
After a panic the unwinder uses registers itself, so the test only requires that the call's pattern is gone.
The test fills every register with its own pattern, reads them back as the positive control, clears and reads again.
`aarch64` is built and tested in CI only, not on a device of ours.

### Locked heap scope (#384)

`secret_heap::scope(size_kib, f)` (feature `secret-heap`) serves all allocations of the calling thread from its own region
while `f` runs: `memfd_secret` (#480)/`VirtualAlloc`, never swapped, excluded from dumps (Linux), absent in a forked child (Linux),
created per call and overwritten completely afterwards. Freed blocks up to 1 MiB are wiped at once and reused by power-of-two
size class, only by the thread owning the region, so streaming readers (allocate, use, free) stay bounded (#479). The program installs the allocator itself
(`#[global_allocator] static A: SecretAlloc = SecretAlloc;`); `pqkeep-platform` never does. The `pqkeep` crate does it with its
default feature `secret-alloc`, see [Allocator requirement](#allocator-requirement). The return value must be pointer-free
(`Plain`: numbers, arrays, tuples; `Vec`, `Box`, references and raw pointers are rejected at compile time, checked by
the [platform integration harness](../../../platform/pqkeep-platform/tests/compile_fail_tests.rs) on Ubuntu x86_64 and
Windows x86_64 with stable Rust). A panic in `f` is re-raised with a fixed message after the payload was dropped inside the region.
Fail-closed: a full region returns null (infallible allocations abort the process, `try_reserve` reports the error), without `SecretAlloc` as
global allocator `scope` returns `NotInstalled` and runs nothing, missing dump exclusion or fork wiping (Linux) fails the setup, and an
allocation still alive after the call (cache, `Box::leak`, another thread) aborts the process before the region is touched. A panic
is re-raised only with unwinding; a panicking payload destructor aborts. Measured demand and recommended sizes are in `secret_heap::sizes`
(ML-DSA-87 about 183 KiB, AES-256-GCM about 8 KiB, Argon2id one block of `memory_kib`).
`secret_heap::outside(f)` lets buffers that lock and overwrite themselves (`SecretBytes` and relatives) allocate from the system inside a scope; only the provider's temporaries stay in the region (#386, step 1).
Not covered: other threads (Argon2 `parallel`; start the `rayon` pool before the first scoped call), `async`, PQKeep's own
`SecretBytes` (they lock pages themselves and belong outside a region), kernel copies. The test (`tests/secret_heap.rs`)
shows the pattern in the locked region while the call runs (positive control) and nowhere afterwards, and checks
exhaustion, a leaked allocation and the default panic hook in child processes. Called through `hardened::run` (AEAD since #386 step 3).

### Entry point `hardened::run` (#386, step 2)

`pqkeep_platform::hardened::run(kind, f)` (feature `hardened`) runs `f` on the secret stack with a locked heap region and wipes stack, region and
vector registers afterwards. `Kind` (`Aead`, `Kdf { memory_kib }`, `Kem`, `Dsa`) selects the sizes from the `sizes` tables of both modules (ML-KEM: heap demand not measured yet, the ML-DSA value applies). The heap region is the inner layer because the stack pool allocates its own blocks, which would outlive the region. Errors (`HardenedError`) occur before the run, also `NotInstalled` without `SecretAlloc`. The limits of both parts apply. Since step 3 AEAD calls it (below).

### AEAD through `hardened::run` (#386, step 3)

The AES-256-GCM key schedule (`aead::cipher`), encryption (`aead::seal_locked`, also used per chunk by the stream format) and
decryption (`aead::open`, `Stream::open`) run in `hardened::run(Kind::Aead, …)`. The cipher state (`SecretState`) and the
plaintext buffer (`SecretBytes`) are locked before the call; inside, only the computation runs, and only a success flag and
the tag (pointer-free) come back. A failed setup is an error, never an unprotected run: `Error::AllocatorMissing` without
`SecretAlloc`, otherwise `Error::MemoryLock`. Each call additionally locks a fresh 64 KiB heap region and runs on a 64 KiB secret stack; on Linux the
wiped stack stays locked per thread for reuse, so every thread that has used AEAD keeps 64 KiB of the lock budget.
Calls must not be nested: on Windows a `hardened::run` inside another one (or inside `secret_stack::run`) fails because the
thread already is a fiber (`Error::MemoryLock`); later chains therefore must not wrap AEAD in a hardened run of their own.
Targets other than Linux and Windows have no entry point; there AEAD runs directly as before #386.
The vendored AES/GCM patches stay until step 4 removes them one by one; `tests/memory_residue_aead_stack.rs` must stay
green then.

### Allocator requirement

The locked heap region needs `SecretAlloc` as the program's global allocator. The `pqkeep` library installs it itself with
the feature `secret-alloc` (on by default), so the CLI, the server and library users with default features behave the
same. Without the feature, a program must declare `#[global_allocator] static A: SecretAlloc = SecretAlloc;` itself;
otherwise every AEAD operation fails with `Error::AllocatorMissing` (fail-closed, no weaker path). The `pqkeep` binaries do
not build without the feature; a pure CLI without network code is built with
`--no-default-features --features secret-alloc`. Programs with their own global allocator (e.g. `mimalloc`) cannot
combine it with `SecretAlloc` yet (#402).

The stack probe's direct-call positive control keeps its test key live while scanning,
after AEAD has returned. A retired frame is not a reliable control: subsequent calls
may overwrite it. The protected-call check still requires zero caller-stack matches
after return; no missing positive control is accepted or skipped.

On Linux the test probe queries the actual current pthread stack bounds through
a read-only, feature-gated platform fixture. A `/proc` VMA is not assumed to be
the thread stack. Each scan intersects fresh readable mappings with those bounds,
merges adjacent parts to preserve boundary matches, and fails on read errors
instead of reporting an incomplete scan as zero matches. The three isolated FFI
blocks query/destroy only own attribute objects; no thread settings are changed.
See [pthread_getattr_np](https://man7.org/linux/man-pages/man3/pthread_getattr_np.3.html).
The focused stack regression runs before the unchanged full CI suites using the
existing approved own-process lock-budget runner.

## Tests

`tests/hardening_*.rs` and `src/hardening/memlock_tests.rs`: locking and releasing (on Linux also via
`VmLck` in `/proc/self/status`), shared pages with the counter, rejection when locking is forbidden
(`RLIMIT_MEMLOCK` = 0), core dump limit and "not dumpable" after start. The
[audit probes](../security/SECRET_LIFETIME_TESTS.md) separate measured remaining copies from fixed paths.

`tests/memory_residue.rs` (#385) is the residue test: after ML-KEM-1024, ML-DSA-87, AES-256-GCM and Argon2id
through the real code paths, it scans the process memory (Linux: `/proc/self/smaps` and `mem`; Windows:
`VirtualQuery` and the working-set `Locked` bit, scanner in `pqkeep-platform` behind the `residue-scan` feature) for
16-byte patterns of the seed, key, passphrase and derived secrets, while the objects live and after they are dropped.
Hits in locked pages are allowed, hits anywhere else fail the test. An incomplete read or memory-region query now
fails the measurement; adjacent regions are checked for a spanning pattern.
Linux guard pages that glibc installs inside a nominally writable mapping are excluded only when `/proc/self/pagemap`
marks them as guards (bit 58); an incomplete pagemap read fails the measurement. The kernel reports this marker only from
Linux 6.15; with a glibc that installs such lightweight guards on Linux 6.13/6.14 the unmarked guard stays in the scan,
the read fails and the residue test fails closed (no unreadable page is ever treated as a guard). Run the residue tests
on a kernel ≥ 6.15 or with a glibc that uses conventional guard mappings. The patterns are only held inverted so
that they never appear in memory themselves, and a deliberate heap copy is the positive control. The process-wide
residue cases run serially in CI because other test threads can remove mappings during a scan. The probe reads its
own stack and heap through volatile raw-pointer accesses rather than creating slices over probe bytes. Not judged:
the stack of the test thread, values that exist only during the operation, kernel copies, swap and dumps. The old
#385/#386/#403 residue results must be re-collected on the final revision under Linux and Windows (#413).

`tests/memory_residue_aead_stack.rs` (#386) also judges the calling thread's stack: after `aead::seal` and `aead::open`
with key and plaintext in `SecretBytes`, no 16-byte prefix of the key (also round key 0) or the plaintext may lie on that
stack or anywhere else outside locked pages; a deliberately live stack copy is the positive control.

The working notes of the secret-lifetime audit (#147: workspaces, owners, borrowed codecs) are kept in the [archive](../security/archive/MEMORY_HARDENING_147_NOTES.md).
