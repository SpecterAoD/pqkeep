# Memory and process hardening

Locking secret memory is **mandatory**; there is no unlocked fallback. The managed secret types enforce
it. That is not proof that every copy made by a library or the compiler is covered; the limits are named
below. Application code keeps
`forbid(unsafe_code)`; all `unsafe` of our own is in `crates/secretrun`.

## Rules

1. No secret instance and no processing of new secrets without full page locking.
2. `SecretBytes` and `SecretWorkspace` never grow; create them before input or writing.
3. Wiping on reuse and release stays in addition to locking: wipe → unmap.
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

## Secret buffers

`SecretBytes` (bytes) and `SecretWorkspace<T>` each have their own `memfd_secret` mapping, like stack and heap region
[below](#memfd_secret-for-stack-heap-region-and-buffers-480). Length and content lie in it; the object outside holds only
the address. It is overwritten before it is unmapped (test `crates/secretrun/src/secret_buffer_tests.rs`). If the
process is killed, the kernel overwrites the pages when it frees them. Buffers never grow and take at least one page each. Without
`memfd_secret` or quota there is `Error::MemoryLock` and no object; `--allow-without-secretmem` applies to buffers too.

There is no way to take over an existing `Vec`: `from_slice` copies, and the caller remains responsible for the original.

Linux needs a sufficient `RLIMIT_MEMLOCK` ([INSTALL.md](INSTALL.md#locked-memory-memlock), #325); without it a message
names limit and remedy. While `memfd_secret` memory exists, the kernel switches hibernation off (test
`crates/secretrun/tests/hibernation.rs`). Memory permitted by `--allow-without-secretmem` is written to disk by hibernation:
use full-disk encryption or avoid it.

The budget must cover all secrets alive at the same time and the entire Argon2id working memory. The program raises neither
limits nor privileges and never reduces the Argon2id parameters.

Terminal input is read with `rustix` directly into locked memory, without a buffered reader. A
mode without echo and editing is held from before the prompt until the input is complete; restoring it is checked. Ctrl-C is handled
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
| Core dumps | leave out secret stack, heap region and buffers | turns them off (`RLIMIT_CORE` = 0): registers and all other memory would be in the dump |
| Other processes of the same account | cannot read `memfd_secret` memory | sets `PR_SET_DUMPABLE` = 0: registers and permitted `mlock` memory would be readable, and the program could be controlled |
| `fork` | secret stack, heap region and buffers are absent in the child; reading a buffer there ends the child | starts child processes before it loads secrets |
| Allocator | report `AllocatorMissing` | installs `SecretAlloc` |

`pqkeep_cli::hardening::harden_process()` applies both settings, `observe_process()` only reads the current state. After `exec`
the kernel sets the dumpable flag again, so a child program has to set it itself; the core limit is inherited.

## Wiping, panic and binary

- **Wiping:** secret types wipe on drop. Derived keys are released right after their last use. The
  compiler may still copy values into registers or onto the stack; safe Rust cannot fully prevent this. The
  secret stack below limits it.
- **Panic = abort (release):** destructors do not run, so PQKeep wipes nothing. The kernel overwrites
  `memfd_secret` pages when it frees them, and core dumps are off. `SIGKILL` behaves the same. What
  the kernel keeps is described [below](#after-a-forced-end). Temporary plaintext may remain, see
  [fault tests](DEVELOPMENT.md#faults-and-crash-recovery).
- **Binary:** CI checks the release binary for PIE, full RELRO and a non-executable stack.

## After a forced end

`SIGKILL` or an abort in the middle of the work leaves copies that only the kernel can remove (#600). Measured on 2026-12-31 by
stopping a virtual machine right after the kill and searching all of its RAM; Ubuntu 24.04 (Linux 6.8) and Debian 13
(Linux 6.12), x86_64. The table gives the runs with a finding out of all runs, and only for values that the same search found
while the process lived. Zero findings are no proof that a copy is impossible.

| Copy | Found after the kill | With `init_on_free=1` |
|---|---|---|
| Passphrase in the terminal buffer, up to 0.3.0-beta.3 | 24 of 24, while the terminal stayed open | 24 of 24 |
| The same, current version | 0 of 48 | 0 of 36 |
| age: key of the file content | 15 of 20 | 0 of 16 |
| OpenPGP: parts of the AES key of the message | 24 of 32 | 0 of 28 |
| OpenPGP: parts of its GHASH key (detects changes) | 13 of 32 | 3 of 28 (8 or 16 bytes) |
| age: private key and shared secret (X-Wing) | 0 of 20 | 0 of 16 |

The remaining parts can be enough to compute the AES key of that message or to read that file; other messages and files are not
affected. Some were still there after 60 seconds without load, none after a further 60 seconds of work. Not measured: private OpenPGP
keys, the key derived from the passphrase, aarch64, a machine with little free memory.

The kernel overwrites what was read from a terminal only in line mode without echo. PQKeep therefore reads with `ICANON` and
`EXTPROC`: each byte still arrives at once and unedited. In this mode the kernel drops input above 4095 bytes, so PQKeep
refuses a full buffer instead of using a passphrase that was cut off (tests `tests/test_terminal_secret.py`). The program on the other
side of the terminal, such as SSH, tmux or the terminal window, has buffers of its own that PQKeep cannot reach.

The keys were most likely in registers that the kernel saved when it interrupted the process. It frees that memory without overwriting
it, unless it was started with [`init_on_free=1`](INSTALL.md#freed-kernel-memory-init_on_free). That option helps a lot, but not completely:
the three remaining findings were at the place of a saved general register at the end of a memory page, most likely on a kernel stack that Linux
keeps for the next process instead of freeing it (not proven). PQKeep does not warn if the option is missing: it can come from the
command line or from the build of the kernel, and a normal account cannot read it reliably.

## Entry point `secretrun::run` (#386)

`secretrun::run(limits, input, f)` runs `f(input)` on a secret stack, serves its heap allocations from a locked region, clears the
registers and wipes both afterwards. Rules, limits, errors, evidence and cost are in the
[README of the library](../crates/secretrun/README.md), its `unsafe` places in [UNSAFE.md](../crates/secretrun/UNSAFE.md).
This section describes how PQKeep uses it.

- The sizes are in `crates/pqkeep-container/src/crypto/guarded.rs`. AES-256-GCM (`aead`) runs through `run`: key schedule,
  encryption and decryption see only buffers that were locked before, and only a success flag and the tag come back.
  The functions take keys as `&SecretBytes`; everything else that enters a call is marked `Public` in the code.
  Deriving age and OpenPGP keys and processing their files use larger limits.
- Only the program installs the allocator; the libraries never do. If it is missing, the operations fail with
  `Error::AllocatorMissing` (test `crates/pqkeep-cli/tests/secret_heap_missing.rs`).
- Freed blocks up to 1 MiB are wiped at once and reused, so streaming readers stay bounded (#479).

### `memfd_secret` for stack, heap region and buffers (#480)

All three are `memfd_secret` memory: removed from the kernel's direct map, never swapped, excluded from dumps and not
inherited by a forked child. `/proc/<pid>/mem` (also for root), `ptrace` and kernel read bugs through the direct map do not
reach them (test `crates/secretrun/tests/process_boundaries.rs`). This includes the working memory of Argon2id.

The kernel charges the memory per user against `RLIMIT_MEMLOCK`; `CAP_IPC_LOCK` does not lift this. Without
`memfd_secret` or quota nothing runs. Only `--allow-without-secretmem` permits merely locked memory, with a warning; if
locking fails too, it still stops (tests `crates/pqkeep-cli/tests/cli_secretmem_fallback.rs`).

### Registers (#384, #599)

All registers that a call may change are set to zero on every exit of `run`, also after a panic, and before `run` leaves
the secret stack: vector and mask registers, general registers, x87/MMX and the SVE predicates. A signal during the wipe
finds none of their content (tests `crates/secretrun/tests/signal_during_wipe.rs` and `registers.rs`). During the call the thread has a
locked alternate signal stack, so that handlers with `SA_ONSTACK` find their saved registers there and not in normal
memory (#634, test `crates/secretrun/tests/signal_stack.rs`). AMX, SME and APX are
not cleared, because no hardware was available to test it. Other
architectures refuse to build (`compile_error!`, test `tests/test_unsupported_arch.py`; **unverified**: no mutation result, see QA1-CLAIM-001 in the
[evidence matrix](EVIDENCE.md)).

## Tests

`crates/pqkeep-cli/tests/hardening_*.rs` and `crates/secretrun/src/secret_buffer_linux_tests.rs`: kind of memory (`/proc/self/smaps`),
wiping before release, `fork`, refusal without a lock limit, core dump limit and "not dumpable".

`crates/pqkeep-cli/tests/memory_residue.rs` (#385) derives age and OpenPGP public keys and runs AES-256-GCM and Argon2id through the
real code. It then scans the process memory (`/proc/self/smaps` and `mem`) for 16-byte patterns of seed, key,
passphrase and derived secrets, while the objects live and after they are dropped. Hits outside locked pages fail
the test. The patterns are held inverted only; a deliberate copy is the positive control. An incomplete read fails
the measurement. The stack of the test thread is judged separately by `crates/pqkeep-container/tests/memory_residue_aead_stack.rs`.
`crates/pqkeep-age/tests/age_memory_residue.rs` and `crates/pqkeep-openpgp/tests/pgp_memory_residue.rs` scan a fresh process after encrypting, decrypting
and a late authentication failure.

Secrets that a calculation makes from others, and other encodings, have tests of their own (#636, #663). A fresh process does
the work and then searches all its readable memory, locked pages too, for pieces of 8 or 16 bytes:

| Test | Searched, and not found afterwards |
|---|---|
| `crates/secretrun/tests/derived_keys.rs` | round keys 2 to 14 of AES-256, also for decryption and bitsliced; GHASH key and its powers |
| `crates/pqkeep-container/tests/memory_residue_derived.rs` | Argon2id output and the AES and GHASH values made from it, after unlocking and protecting |
| `crates/pqkeep-openpgp/tests/pgp_derived_residue.rs` | session key, HKDF output and the AES and GHASH values made from it, after decrypting |
| `crates/pqkeep-cli/tests/shared_secret_residue.rs` | ML-KEM shared secret, after encrypting and decrypting age and OpenPGP files; ML-KEM seed, after decrypting |
| `crates/pqkeep-age/tests/age_derived_residue.rs` | X-Wing shared secret, HPKE secret, wrap key, file key, payload key and key of the header MAC, after encrypting and decrypting |
| `crates/pqkeep-cli/tests/passphrase_residue.rs` | passphrase as typed, decomposed, normalised, in lower case and with letters for digits, as UTF-8 or UTF-32 |

A copy left on purpose is the control for every piece. Which AES and GHASH representation a cipher really keeps depends on
the CPU; `derived_keys.rs` checks it with a cipher that is not dropped and prints `NOT TESTED` for the others. Not
searched: the random values that an encryption puts into ML-KEM and X25519, which only that process knows, and every other
intermediate value.

The tests of `secretrun` and of `examples/aes-gcm` run twice in CI, once unoptimised and once with the release
profile (LTO), because the optimiser decides which copies and which wipes exist (#611). The tests of the other
crates run unoptimised only.

glibc may install guard pages inside a mapping; they are skipped only if `/proc/self/pagemap` marks them. The kernel
reports this from Linux 6.15; on 6.13/6.14 with such a glibc the residue test fails instead of skipping them.

Not judged: values that exist only during an operation, kernel copies and swap.

Only short-lived CI test processes get a memlock budget of 2 GiB. `scripts/ci_locked_exec.py` changes only its own limit,
runs only with `GITHUB_ACTIONS=true`, accepts fixed test profiles only and rejects root test processes. Package-test
containers get the same budget through `--ulimit`, without added capabilities. Denial tests with a zero budget are
mandatory.

## Limits

Locking does not defeat a compromised root account or kernel, power loss or a kernel crash dump (#601), every compiler, register or provider stack
copy, or the skipped destructors on abort and `SIGKILL`. These limits do not permit an unlocked fallback. This is no
complete audit of external providers or the operating system.
