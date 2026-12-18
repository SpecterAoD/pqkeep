# Threat model

**English** | [Deutsch](../../de/reference/THREAT_MODEL.md)

> This document covers the basic design (format v1). Later format versions (v2–v4) are described in the [format overview](FILE_FORMAT.md#versions-at-a-glance).

**Evidence and boundaries (#151):** the [attack matrix](../security/ATTACK_TEST_MATRIX.md) separates
implementation, coverage and execution. Old valid key files and `.pqkf` remain readable: no replay
register, trusted freshness counter or global minimum-version state. Fresh nonces do not prevent
whole-file replay. Version relabelling, reduced KDF parameters and slot tampering are checked
separately; v1 remains supported. Re-encryption cannot revoke old copies. Ordinary error cleanup
does not prove crash/OOM/power-loss recovery: abort/SIGKILL skips Drop and temporary plaintext may
remain. Windows lacks an equivalent sandbox/dedicated ACL validation; Landlock remains kernel-dependent.
Secret memory must be fully locked or processing fails (see security/LOCKED_SECRETS.md). See FILE_FORMAT.md/FORMAT.md for source/publication/FAT races. STREAM buffers
are bounded, but source/path bookkeeping and Argon2 require additional memory.

The approved [fault/recovery test design](../security/FAULT_RECOVERY.md) (#152) defines the
commit boundary, preservation and isolated process termination. Step B implements local
envelope/STREAM fault tests; C adds factor/archive/decrypt/cleanup and parent-sync faults plus
Windows sharing locks. D adds acknowledged child kills and fresh verification processes.
[Native evidence](../security/FAULT_RECOVERY_EVIDENCE.md) is recorded; OS/power-loss guarantees remain open.

**Goals:** confidentiality and integrity of stored private keys against offline attackers who obtain
the key file, and of encrypted files/directories (`.pqkf`), also against future quantum computers.

**In scope:** passphrase brute force (Argon2id, passphrase rules, generator); tampered key files
(full-header AAD, strict parser, downgrade protection, public key re-derivation); tampered `.pqkf`
files (STREAM, header hash as AAD, checksums); **malicious but correctly encrypted archives** in
recipient mode (strict path rules, no symlinks/devices, limits, temporary output, no partial output,
no overwriting); malformed CLI/API input (validation, limits, property tests); API resource
exhaustion (body ≤ 64 KiB, header/overall timeouts, no keep-alive, connection cap, per-client rate
limit, Argon2 memory budget → 503; no file encryption via API); unauthorised API access (loopback by
default, 256-bit token stored as hash, constant-time comparison, lockout after 5 failures; browser requests and foreign `Host` values rejected so a web page cannot use the local API or lock the user out, #253; TLS via reverse
proxy); timing of `/v1/validate` (padded to a fixed minimum duration); exploitation of a bug in pqkeep or a library (Linux sandbox: Landlock limits paths – none for the
API – and seccomp forbids `execve`/`fork`/`ptrace`, network in the CLI and new sockets in the API; menu
actions run as separate processes, see `SANDBOX.md`); the context menu passphrase in window mode (only
through a pipe from the password window into the sandboxed child, never via arguments/environment;
limit: zenity/kdialog or PowerShell/.NET keep it briefly unzeroed in their own memory); secrets in swap/core dumps (page locking, core dump suppression on Linux, same-account process/debugger access blocked on Linux and Windows (#149), immediate zeroing –
best effort); supply chain (locked dependencies, cargo-deny, weekly audit, signed commits/releases).
A forged sender of a `.pqkf` is addressed by the optional sender signature (format v3, #44): ML-DSA-87 over
the header including recipients and the ciphertext, a key commitment against different plaintexts per
recipient, verification before any output and `--signer` to require a specific sender; who stands behind
the fingerprint remains an out-of-band trust question.

**Visible despite encryption:** key file metadata, public key, algorithm, creation time; `.pqkf`
mode, KDF parameters or recipient ID, approximate total size.

**Out of scope:** compromised host (malware, keyloggers), hardware side channels, local attackers with
write access to the source directory during encryption (TOCTOU), programs of the same user account
changing the context menu entries (Linux `~/.local/share`, Windows `HKCU\Software\Classes`; `integrate
status` reports modified entries), secure deletion of originals, FIPS 140
validation and external audit.

## Rekey (#109): interrupted replacement

Authenticate old protection before writing; require a strong new passphrase and the same
v2 factor. Keep key identity and format, disallow KDF reduction. New outputs/backups use strict
no-replace publication; confirmed in-place replacement commits an exact old encrypted backup
first. Never adopt stale temps or overwrite a committed backup. Trusted directories and one
writer are required: snapshot checks are not atomic CAS or process locks. Process-kill tests
prove no OS-crash/power-loss durability; parent sync remains best effort. Windows sharing tests
add no AV/reparse/ACL guarantee. Old copies retain old protection and are not revoked/securely
erased. See [REKEY.md](../user/REKEY.md) and [design/test invariants](../security/REKEY_DESIGN.md).

## Archive listing (#117)

Explicit `list` metadata disclosure: discard payload, release bounded names/sizes only after
full integrity/structure checks, no disk spool. Errors contain no internal archive paths; only
the requested listing contract exposes them after success. Integrity is not sender identity.
Conflicts are checked independently of entry order; metadata/bookkeeping consume additional
bounded memory, without full erasure/OOM guarantees. Existing source/OS boundaries remain.
