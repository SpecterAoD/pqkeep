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
| Argon2id | Unmodified `argon2`, completely inside `run`, including its working memory of up to 1 GiB. |
| AES-GCM (key file) | Unmodified `aes-gcm`, completely inside `run`; decryption in place in `SecretBytes`. Encryption works in place on a locked copy of the plaintext and only then produces a ciphertext `Vec`. |
| private keys: new or unlocked | Random bytes and decrypted key material go directly into `SecretBytes`; public parts are derived inside `run`. |
| age identity import | The file is read into `SecretBytes` and parsed inside `run`; the seed goes into `SecretBytes`. |
| age and OpenPGP: encrypt, decrypt, sign | Completely inside `run`: private-key operations, session and file keys, and the buffers for the file content. |
| stdin passphrases | Raw duplicated OS handle, bounded direct reads into locked memory; no line buffering or read-ahead into the next secret. |
| passphrase files | Owner, type and mode checks, bounded direct reads into locked storage. |
| terminal | Keys are read without echo; full input and confirmation stay in locked buffers. |
| generated passphrase | Locked output and RNG pool; no intermediate `String`. |
| passphrase assessment | Character, pattern and dictionary copies use locked buffers; only non-secret assessment metadata is kept. |
| normalization | NFKC output goes directly into pre-locked storage. |

The table describes specific allocations; complete process-wide coverage has not been established. The two remaining
provider patches are documented in [`vendor/README.md`](../vendor/README.md).

## Locked buffers

Every `SecretBytes` buffer is locked with `mlock` when it is created, before a secret is written to it. A
reference counter per page ensures that releasing one secret never unlocks another one on the same page.
Release order: wipe → unlock → free. A failed lock returns `Error::MemoryLock` and no object. The
descriptors of the buffers (`SecretState`, `SecretWorkspace`) are locked as well before they are filled.
Buffers never grow.

`SecretBytes::new(Vec)` takes over a buffer of the caller: PQKeep does not copy it, but cannot protect it
retroactively either. Inside `run` such a buffer lies in the memory of the call. That memory is locked as a whole, so the
buffer takes no lock of its own (test `crates/secretrun/tests/region_lock.rs`).

Linux needs a sufficient `RLIMIT_MEMLOCK` ([INSTALL.md](INSTALL.md#locked-memory-memlock), #325); without it a message
names limit and remedy. Hibernation writes locked memory to disk as well: use full-disk
encryption or avoid hibernation.

The budget must cover all secrets alive at the same time and the entire Argon2id working memory. The program raises neither
limits nor privileges and never reduces the Argon2id parameters.

Terminal input is read with `rustix` directly into locked memory, without a buffered reader. Raw
mode without echo is held from before the prompt until the input is complete; restoring it is checked. Ctrl-C is handled
as a key so that the guards run. PQKeep installs no signal handler: if another process ends it by a signal during the
input, the terminal stays without echo ([KEYS.md](KEYS.md#passphrase-rules)).

## Process hardening

At start the CLI sets `RLIMIT_CORE` = 0 and `PR_SET_DUMPABLE` = 0 and reads both back. If one cannot be set
or confirmed, the program exits before it handles arguments or passphrases. No other process of the same
account can then attach with `ptrace` or read `/proc/<pid>/mem`; root still can. An attached process cannot read
`memfd_secret` memory, but it can make the program itself write the key out.

PQKeep starts no other programs (test `tests/test_no_child_process.py`), so no child process can inherit a secret.
If a program built on the libraries starts one, open key, source and output files are closed in it
(test `open_files_are_not_inherited`); the same holds for PQKeep's copies of stdin and stdout.
Passphrases are not accepted as arguments, and a usage error does not repeat a typed value
(test `usage_errors_do_not_repeat_values`). The argument itself still is in `/proc` and in the shell history.

### Library and program (#147)

The libraries protect their own memory and fail if they cannot. They never change limits, privileges or settings of
the whole process: that is up to the program that uses them.

| Topic | The libraries | The program |
|---|---|---|
| Locked memory | lock and wipe, else return an error | provides enough `RLIMIT_MEMLOCK` |
| Core dumps | leave out secret stack and heap region | turns them off (`RLIMIT_CORE` = 0): `SecretBytes` buffers and registers would be in the dump |
| Other processes of the same account | cannot read `memfd_secret` memory | sets `PR_SET_DUMPABLE` = 0: `SecretBytes` buffers and permitted `mlock` memory would be readable |
| `fork` | secret stack and heap region are absent in the child | starts child processes before it loads secrets: a forked child gets an unlocked copy of `SecretBytes` buffers until it calls `exec` |
| Allocator | report `AllocatorMissing` | installs `SecretAlloc` |

`pqkeep::hardening::harden_process()` applies both settings, `observe_process()` only reads the current state. After `exec`
the kernel sets the dumpable flag again, so a child program has to set it itself; the core limit is inherited.

## Wiping, panic and binary

- **Wiping:** secret types wipe on drop. Derived keys are released right after their last use. The
  compiler may still copy values into registers or onto the stack; safe Rust cannot fully prevent this. The
  secret stack below limits it.
- **Panic = abort (release):** destructors do not run, so PQKeep wipes nothing, but the memory returns to the
  operating system and core dumps are off. `SIGKILL` behaves the same. Temporary plaintext may remain, see
  [fault tests](DEVELOPMENT.md#faults-and-crash-recovery).
- **Binary:** CI checks the release binary for PIE, full RELRO and a non-executable stack.

## Entry point `secretrun::run` (#386)

`secretrun::run(limits, f)` runs `f` on a secret stack, serves its heap allocations from a locked region, clears the
vector registers and wipes both afterwards. Rules, limits, errors, evidence and cost are in the
[README of the library](../crates/secretrun/README.md), its `unsafe` places in [UNSAFE.md](../crates/secretrun/UNSAFE.md).
This section describes how PQKeep uses it.

- The sizes are in `crates/pqkeep-container/src/crypto/guarded.rs`. AES-256-GCM (`aead`) runs through `run`: key schedule,
  encryption and decryption see only buffers that were locked before, and only a success flag and the tag come back.
  Deriving age and OpenPGP keys and processing their files use larger limits.
- Only the program installs the allocator; the libraries never do. If it is missing, the operations fail with
  `Error::AllocatorMissing` (test `crates/pqkeep-cli/tests/secret_heap_missing.rs`).
- Freed blocks up to 1 MiB are wiped at once and reused, so streaming readers stay bounded (#479).
- `SecretBytes::new` with a `Vec` allocated in the call must not leave it: use `from_slice` there.

### `memfd_secret` for stack and heap region (#480)

Both are `memfd_secret` memory: removed from the kernel's direct map, never swapped, excluded from dumps and not
inherited by a forked child. `/proc/<pid>/mem` (also for root), `ptrace` and kernel read bugs through the direct map do not
reach them (test `crates/secretrun/tests/process_boundaries.rs`). This includes the working memory of Argon2id. The `SecretBytes` buffers are **not** covered; those stay `mlock`ed.

The kernel charges the memory per user against `RLIMIT_MEMLOCK`; `CAP_IPC_LOCK` does not lift this. Without
`memfd_secret` or quota nothing runs. Only `--allow-without-secretmem` permits merely locked memory, with a warning; if
locking fails too, it still stops (tests `crates/pqkeep-cli/tests/cli_secretmem_fallback.rs`).

### Vector registers (#384)

All vector registers are set to zero on every exit of `run`, also after a panic, and before `run` leaves the secret
stack: a signal during the wipe finds none of their content (test `crates/secretrun/tests/signal_during_wipe.rs`). Other
architectures refuse to build (`compile_error!`, test `tests/test_unsupported_arch.py`; **unverified**: no mutation result, see QA1-CLAIM-001 in the
[evidence matrix](EVIDENCE.md)).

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
