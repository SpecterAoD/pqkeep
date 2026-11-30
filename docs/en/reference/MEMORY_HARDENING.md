# Memory and process hardening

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
   capacity and fails if denied. Temporary provider stack/register copies remain outside this guarantee;
   open upstream-copy findings are not approved unlocked fallbacks. Hibernation can persist locked RAM. Recommendation: encrypted swap/page file,
   avoid hibernation or use full-disk encryption.
2. **Core dumps:** CLI startup, including `serve`, attempts `RLIMIT_CORE` = 0 and
   `PR_SET_DUMPABLE` = 0 on Linux. Failed process hardening does not currently gate execution;
   direct library/router callers own their process policy (audit A8). Windows dump policies
   remain externally managed. An explicit harden_process() call adds and verifies current-process
   WER NOHEAP while preserving existing flags; wer_heap_reporting_disabled reports only this
   partial mitigation. Complete/core_dumps_disabled/not_dumpable remain false on Windows.
   No registry/ACL/system change. `DumpType=0` selects a custom dump; LocalDumps operate independently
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

The working notes of the secret-lifetime audit (#147: workspaces, owners, borrowed codecs) are kept in the [archive](../security/archive/MEMORY_HARDENING_147_NOTES.md).
