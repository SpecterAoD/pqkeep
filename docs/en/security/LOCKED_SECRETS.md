# Locked secret memory

Rules for memory that holds secrets. How the locking works: [MEMORY_HARDENING.md](../reference/MEMORY_HARDENING.md).

## Invariants

1. No secret instance and no processing of new secrets without full page locking.
2. `SecretBytes` and typed `SecretBuffer` never grow; allocate and lock before input or writing.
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

The table describes specific allocations. Caller-owned buffers gain no retroactive protection,
provider and compiler copies are not fully accounted for, and complete process-wide coverage has not
been established. Provider patches are documented with provenance in
[`vendor/README.md`](../../../vendor/README.md); there is no replacement algorithm or RNG.

## Lock budget

Linux needs a sufficient `RLIMIT_MEMLOCK` for all secrets alive at the same time and the entire KDF
workspace. The program raises neither limits nor privileges and never reduces KDF parameters; with too
small a budget the operation fails. The Debian package grants only `/usr/bin/pqkeep` `CAP_IPC_LOCK`
(#325, [INSTALL.md](../user/INSTALL.md)). Secret stack and heap scope use `memfd_secret` (#480); its
per-user limit applies even with `CAP_IPC_LOCK`. Weaker only explicitly with
`--allow-without-secretmem`.

## Limits

Locking does not defeat a compromised root account or kernel, hibernation, every compiler, register or
provider stack copy, or the destructor bypass on abort and SIGKILL. These system limits do not permit
an unlocked fallback in the application. This is no complete audit of external providers or the OS.

## Terminal

Raw/no-echo mode is held from before the prompt across the whole input via the safe `rustix` termios
API. Restoration is checked on normal error and success paths. Ctrl-C is handled as a key so that the
guards run.

## Tests and CI budget

Required: denied locks, typed wipe-before-unlock order, bounded input and read errors, multi-line
pipes, independent known-answer tests.

Only short-lived CI test processes get a memlock budget of 2 GiB. `scripts/ci_locked_exec.py` changes
only its own limit, runs only with `GITHUB_ACTIONS=true` and then starts the tests unprivileged. It
accepts fixed test profiles only and rejects unknown profiles, extra arguments and root test processes.
Package-test containers get the same budget through `--ulimit`, with no added capabilities or
privileged containers. Denial tests with a zero budget remain mandatory.
