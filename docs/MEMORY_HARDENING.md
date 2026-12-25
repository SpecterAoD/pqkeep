# Memory and process hardening

Locking secret memory is **mandatory**; there is no unlocked fallback. The managed secret types enforce
it. That is not proof that every copy made by a library or the compiler is covered; the limits are named
below. Application code keeps
`forbid(unsafe_code)`; all `unsafe` of our own is in `crates/secretrun`.

## Rules

1. No secret instance and no processing of new secrets without full page locking.
2. `SecretBytes` and `SecretWorkspace` never grow; allocate and lock before input or writing.
3. Wiping on reuse and release stays in addition to locking: wipe → unlock → free.
4. A lock or allocation failure returns a sanitized `MemoryLock` error, never an unlocked fallback.
5. Container format and derivation bytes do not depend on the locking.

## Data flow

| Boundary | Implementation |
|---|---|
| Argon2 | Caller-owned, typed, locked block storage passed to the RustCrypto API; the entire working allocation is wiped while locked. |
| AES-GCM (key file) | Locked provider state; decryption in place in `SecretBytes`. `seal_locked` copies plaintext into locked work storage, encrypts it in place and only then produces a ciphertext `Vec`. |
| age and OpenPGP private-key operations | Run on the locked, wiped secret stack with the secret heap scope; intermediate values of the providers stay in both. |
| stdin passphrases | Raw duplicated OS handle, bounded direct reads into locked memory; no line buffering or read-ahead into the next secret. |
| passphrase files | Owner, type and mode checks, bounded direct reads into locked storage. |
| terminal | Keys are read without echo; full input and confirmation stay in locked buffers. |
| generated passphrase | Locked output and RNG pool; no intermediate `String`. |
| passphrase assessment | Character, pattern and dictionary copies use locked buffers; only non-secret assessment metadata is kept. |
| normalization | NFKC output goes directly into pre-locked storage. |

The table describes specific allocations; complete process-wide coverage has not been established. Provider patches are
documented in [`vendor/README.md`](../vendor/README.md).

## Locked buffers

Every `SecretBytes` buffer is locked with `mlock` when it is created, before a secret is written to it. A
reference counter per page ensures that releasing one secret never unlocks another one on the same page.
Release order: wipe → unlock → free. A failed lock returns `Error::MemoryLock` and no object. The
descriptors of the buffers (`SecretState`, `SecretWorkspace`) are locked as well before they are filled.
Buffers never grow. The Argon2 workspace is locked as a whole.

`SecretBytes::new(Vec)` takes over a buffer of the caller: PQKeep does not copy it, but cannot protect it
retroactively either.

Linux needs a sufficient `RLIMIT_MEMLOCK` or `CAP_IPC_LOCK`; the Debian package grants the capability only
to `/usr/bin/pqkeep` ([INSTALL.md](INSTALL.md#locked-memory-memlock), #325). Without either, a
message names limit and remedy. Hibernation writes locked memory to disk as well: use full-disk
encryption or avoid hibernation.

The budget must cover all secrets alive at the same time and the entire Argon2id workspace. The program raises neither
limits nor privileges and never reduces the Argon2id parameters.

Terminal input is read with `rustix` directly into locked memory, without a buffered reader. Raw
mode without echo is held from before the prompt until the input is complete; restoring it is checked. Ctrl-C is handled
as a key so that the guards run.

## Process hardening

At start the CLI sets `RLIMIT_CORE` = 0 and `PR_SET_DUMPABLE` = 0 and reads both back. If one cannot be set
or confirmed, the program exits before it handles arguments or passphrases. No other process of the same
account can then attach with `ptrace` or read `/proc/<pid>/mem`; root still can.

Library callers are responsible for their own process: `harden_process()` applies the same settings,
`observe_process()` only reads the current state.

## Wiping, panic and binary

- **Wiping:** secret types wipe on drop. Derived keys are released right after their last use. The
  compiler may still copy values into registers or onto the stack; safe Rust cannot fully prevent this. The
  secret stack below limits it.
- **Panic = abort (release):** destructors do not run, so nothing is wiped, but the memory returns to the
  operating system and core dumps are off. `SIGKILL` behaves the same. Temporary plaintext may remain, see
  [fault tests](DEVELOPMENT.md#faults-and-crash-recovery).
- **Binary:** CI checks the release binary for PIE, full RELRO and a non-executable stack.

## Entry point `secretrun::run` (#386)

`secretrun::run(limits, f)` runs `f` on a secret stack, serves its heap allocations from a locked region and
clears the vector registers. The caller chooses the `Limits`; PQKeep's are in
`crates/pqkeep-container/src/crypto/guarded.rs`. `secretrun::measure` runs the same way and reports the stack and heap
demand of `f`. Errors occur before the run; a failed setup never leads to an unprotected run. AES-256-GCM (`aead`)
runs through it: key schedule, encryption and decryption see only buffers that were locked before, and only a success
flag and the tag come back. Deriving age and OpenPGP keys and processing their files use larger limits.

### Secret stack (#383)

`f` runs on its own stack, which is overwritten completely afterwards. There is a
guard page below it; an overflow ends the process there. One stack is kept per thread and reused. A panic
in `f` is caught on the secret stack and raised again after switching back.

### `memfd_secret` for stack and heap region (#480)

Both regions are `memfd_secret` memory: their pages are removed from the kernel's direct map, so
`/proc/<pid>/mem` (also for root), `ptrace` and kernel read bugs through the direct map do not reach them
(tests `the_secret_stack_cannot_be_read_through_proc_self_mem`,
`the_region_cannot_be_read_through_proc_self_mem`; the residue scanner requires `EIO` for these regions).
They are never swapped, excluded from dumps and not inherited by a forked child. Registers and the
`SecretBytes` buffers including the Argon2id workspace are **not** covered; those stay `mlock`ed.

The kernel charges the memory per user against `RLIMIT_MEMLOCK`; `CAP_IPC_LOCK` does not lift this. It
reports an exceeded quota only on first access (`SIGBUS`), so PQKeep probes every page inside the kernel
before use and returns `Error::MemoryLock` instead, without a signal handler and regardless of the caller's
signal mask (test `a_taken_quota_is_refused_while_the_caller_blocks_sigbus`). Without `memfd_secret` or
quota nothing runs. Only `--allow-without-secretmem` (library:
`Limits::allow_mlock`, per call) permits merely locked memory, in PQKeep with a
warning; if locking fails too, it still stops (tests `crates/pqkeep-cli/tests/cli_secretmem_fallback.rs`,
`the_locked_fallback_needs_explicit_permission`, `the_fallback_never_returns_unlocked_memory`).

### Vector registers (#384)

All vector registers are set to zero on every exit of `run`, also after a panic. `x86_64`: `vzeroall` (AVX) or `pxor` on xmm0–15; `aarch64`: `movi` on v0–v31. With AVX-512 also zmm16–31 and the mask registers. Other
architectures refuse to build (`compile_error!`, test `tests/test_unsupported_arch.py`; **unverified**: no
mutation result, see QA1-CLAIM-001 in the [evidence matrix](EVIDENCE.md)). Not covered:
SVE, AMX, x87/MMX and general registers. The AVX-512 test reports `NOT TESTED` on a CPU without it. After a panic the unwinder uses registers itself, so the test
only requires that the pattern of the call is gone.

### Panic and abort (#382)

Tests: `crates/secretrun/tests/panic_residue.rs`. The panic is raised while AES-256-GCM is working.

- **Unwinding:** the search finds neither key nor plaintext afterwards; the same panic without `run` leaves both. The
  thread stays usable. A destructor that panics while unwinding ends the process.
- **Backtrace:** with `RUST_BACKTRACE` set, the default hook allocates in the region. The process then ends with a
  message, because the region is full or the hook's cache is still alive.
- **Abort:** nothing is wiped. Stack and region are excluded from core dumps: a dump taken in the
  middle of the encryption did not contain key or plaintext, the same without `run` did (measured once by hand, Linux 7.0,
  x86_64 without AVX). Registers are part of every dump and may hold secrets, as may everything outside stack
  and region. Core dumps are the program's responsibility; PQKeep turns them off.

### Locked heap region (#384)

While `f` runs, all allocations of the calling thread come from its own region. The region is created per call and overwritten completely afterwards. Freed blocks up to 1 MiB are
wiped at once and reused by size class, so streaming readers stay bounded (#479).

- The return value must be free of pointers (`Plain`); `Vec`, `Box`, references and raw pointers are rejected
  at compile time ([test](../crates/secretrun/tests/compile_fail_tests.rs)).
- A full region returns null: infallible allocations abort the process, `try_reserve` reports the error.
- An allocation still alive after the call aborts the process before the region is touched.
- Calls cannot be nested; an inner one is refused.
- Buffers that lock and wipe themselves (`SecretBytes`) stay outside the region and may outlive the call (test
  `a_locked_buffer_created_inside_survives_the_call`). `SecretBytes::new` with a `Vec` allocated in the call does not:
  use `from_slice` there.
- Not covered: other threads, `async`, kernel copies.

### Allocator requirement

`run` needs `SecretAlloc` as the global allocator. Only the program installs it, with
`#[global_allocator] static A: SecretAlloc = SecretAlloc::system();`; the libraries never do. If it is missing, the operations
fail with `Error::AllocatorMissing` (test `crates/pqkeep-cli/tests/secret_heap_missing.rs`). A program with another global
allocator wraps it, for example `static A: SecretAlloc<MiMalloc> = SecretAlloc::new(MiMalloc);`; `run` behaves the
same, everything outside it goes to the wrapped allocator (test `crates/secretrun/tests/inner_allocator.rs`, #402).

## Tests

`crates/pqkeep-cli/tests/hardening_*.rs` and `crates/secretrun/src/memlock_tests.rs`: locking and releasing (also via `VmLck` in
`/proc/self/status`), shared pages, refusal without a lock limit, core dump limit and "not dumpable".

`crates/pqkeep-cli/tests/memory_residue.rs` (#385) derives age and OpenPGP public keys and runs AES-256-GCM and Argon2id through the
real code. It then scans the process memory (`/proc/self/smaps` and `mem`) for 16-byte patterns of seed, key,
passphrase and derived secrets, while the objects live and after they are dropped. Hits outside locked pages fail
the test. The patterns are held inverted only; a deliberate copy is the positive control. An incomplete read fails
the measurement. The stack of the test thread is judged separately by `crates/pqkeep-container/tests/memory_residue_aead_stack.rs`.
`crates/pqkeep-age/tests/age_memory_residue.rs` and `crates/pqkeep-openpgp/tests/pgp_memory_residue.rs` scan a fresh process after encrypting, decrypting
and a late authentication failure.

glibc may install guard pages inside a mapping; they are skipped only if `/proc/self/pagemap` marks them. The kernel
reports this from Linux 6.15; on 6.13/6.14 with such a glibc the residue test fails instead of skipping them.

Not judged: values that exist only during an operation, kernel copies and swap.

Only short-lived CI test processes get a memlock budget of 2 GiB. `scripts/ci_locked_exec.py` changes only its own limit,
runs only with `GITHUB_ACTIONS=true`, accepts fixed test profiles only and rejects root test processes. Package-test
containers get the same budget through `--ulimit`, without added capabilities. Denial tests with a zero budget are
mandatory.

## Limits

Locking does not defeat a compromised root account or kernel, hibernation, every compiler, register or provider stack
copy, or the skipped destructors on abort and `SIGKILL`. These limits do not permit an unlocked fallback. This is no
complete audit of external providers or the operating system.
