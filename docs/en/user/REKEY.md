# Change a key file passphrase

**English** | [Deutsch](../../de/user/REKEY.md)

`pqkeep rekey` renews the passphrase protection of a **private key file**. It keeps the
same key material, key ID (including AES), public key, creation time, metadata and v1/v2
format. Existing recipient archives and signatures continue to use that identity.
It does not change a `.pqkf` archive's own passphrase or rotate/revoke the underlying key.

### New output: keep the original

```text
pqkeep rekey jane.key.json --out jane.new.key.json
```

Enter the old passphrase, then a strong new passphrase twice; terminal input is hidden.
New passphrases require the existing strength rules (128 bits by default, up to 256 with
`--min-bits`). Old credentials are authenticated without imposing the new strength threshold.
The output must not exist. The original file stays unchanged. Inspect the result and verify
it by opening a known recipient archive or signing test data before changing your backup policy.
`inspect` checks structure and public metadata; it alone does not authenticate the passphrase.

### Explicit replacement with an exact backup

```text
pqkeep rekey jane.key.json --out jane.key.json --backup jane.previous.key.json --force
```

This asks for confirmation before replacing the source. The backup must be a separate,
absent path. PQKeep publishes the exact old encrypted bytes there **before** replacing the
source. It never overwrites an unrelated existing output or an existing backup, even with
`--force`. Unix sources with additional hard links cannot be replaced in place; use new output.
Source, output and backup directories must be trusted and have only one writer.

For a v2 key add `--factor-file PATH` pointing to the **same factor** used for the old key.
The factor is neither removed nor rotated. Both new key and old backup still need it.
Giving a factor to a v1 key, or omitting it for v2, is an error.

### Automation and library use

```text
pqkeep --batch rekey jane.key.json --out jane.new.key.json --passphrase-stdin
```

Supply exactly three UTF-8 lines over stdin: old passphrase, new passphrase, new passphrase
confirmation; terminate each with LF (CRLF is supported), then close stdin. Each line,
including its terminator, is limited to 4 KiB. Missing/extra lines, invalid UTF-8 and a mismatched
confirmation fail without publishing a result. Never put secrets in command arguments,
environment variables or shell history. In-place batch replacement additionally requires
`--backup`, `--force --yes`. Without explicit stdin, batch never prompts.

This command rejects global `--passphrase-file`: one file would be ambiguous between old and
new credentials. Existing commands keep their established passphrase-file behavior.

The library provides `KeyFile::rekey` for an authenticated in-memory rewrap and `RekeyFile`
with `RekeyOptions` for bounded regular-file input and safe publication. The latter checks
the original encrypted bytes again before commit; it is **not** an atomic compare-and-swap
or a process lock. Default KDF parameters stay exactly the same, with fresh random salt and
nonce. Only the core API accepts explicit KDF changes; no memory, iteration or parallelism
component may be reduced. Reusing the same strong credential is allowed for a protection refresh.

### Recovery and limits

| Failure point | Observable state |
|---|---|
| Before backup publication | Original remains; a process kill may leave a private encrypted temp |
| During/after backup publication | Original remains; a complete old backup may already exist |
| Before source replacement | Original plus complete backup; encrypted temp may remain |
| After source replacement | Complete newly protected key plus exact old backup; an error can still be reported |

Do not infer success from a file's name or adopt a leftover temp automatically. Keep the current
key and backup, authenticate the complete key you intend to use, and verify it against known
data. For restore, copy a verified backup to a **new, absent private path**, keeping both existing
copies, then use its old passphrase and (for v2) factor. A retry does not overwrite the committed
backup; choose another new backup path after checking the state. There is no automatic restore.

New outputs and backups require filesystem hard-link support; otherwise rekey fails closed.
Linux uses private new files (0600) and final no-follow/nonblocking reads. Windows creates
new key files and backups with their own private ACL (owner and SYSTEM only), independent of the
directory (#412). Native sharing-lock tests cover read/replace
denial, not antivirus behavior, hostile reparse races or an additional ACL policy. Final-link
checks do not protect against hostile parent-directory writers.

File contents are synchronized before publication; parent-directory synchronization remains
best effort. A process-kill test keeps the kernel running: there is **no OS-crash or power-loss
durability guarantee**. Failed cleanup may leave encrypted temps. Recovery never promotes them.

Old copies and backups retain their old protection. Changing the passphrase does not securely
erase or revoke them, so store them appropriately. No key/container format migration, new
cryptographic algorithm, new dependency, HTTP endpoint or GUI workflow is introduced.

Design, stable acceptance IDs and test paths: [security/REKEY_DESIGN.md](../security/REKEY_DESIGN.md).
Execution evidence and native CI: [PR #282](https://github.com/SpecterAoD/pqkeep/pull/282).
Rollback is a separate reviewed revert of the code, with no data-format conversion.
