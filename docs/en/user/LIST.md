# Archive listing without extraction

**English** | [Deutsch](../../de/user/LIST.md)

`pqkeep list FILE.pqkf` explicitly requests archive names, paths, kinds and sizes after complete
container verification. Payload is streamed, checked and discarded; no output file or temporary
plaintext spool is created. Use a hidden prompt, `--passphrase-stdin` or a protected global
`--passphrase-file` as with `decrypt`; never put credentials in arguments/environment.
`--factor-file` is required when appropriate for the access/key; missing or unused factors fail.
One source per invocation, no `--out` or extraction. Examples are shown above.

**The listing is confidential metadata.** Do not automatically log it; redirecting stdout stores
metadata in plaintext under the caller's control. Text quotes paths, with kind/bytes/path columns
(`-` for directory), then file/directory/byte totals; archive order is preserved. Empty files and
empty directories are distinct.

**Container integrity is not sender identity.** Anyone holding the recipient public key can build
a valid container. Embedded sender signatures remain #44; listing is no backup manifest or restore
verification. No names are returned/printed until all chunks, file checksums, paths/conflicts,
entry count, archive end and STREAM end are verified. Access/authentication/read/limit failure
returns no partial list. stdout is not atomic: a later write/flush failure may truncate already
verified output and must return nonzero. JSON consumers check both complete parsing and exit code.
An already written object can describe successful verification in ok/exit_code even when a later
output failure makes the actual process exit nonzero; no second object is appended.

Only current v1/v2 file/directory containers, no migration/stream type. Listing caps: **10,000 entries,
16 MiB aggregate UTF-8 path bytes**, plus existing path rules. Exceeding either fails without
truncation or disk fallback. Existing `check`/`decrypt` limits remain unchanged. Payload buffering
is streamed; metadata/validation structures use additional bounded memory, so 16 MiB is not a
whole-process memory guarantee. All payload must be read. Existing source/TOCTOU, KDF/memory and
OS limits apply. Linux reuses read-only sandbox grants; Windows gains no equivalent sandbox,
ACL/antivirus guarantee, resume protocol or stale-temp recovery.

Exit codes remain 0 success, 1 general/limit error, 2 usage/factor requirements, 3 incorrect access
or cryptographic tampering; structural/parser errors retain their classification.
Only `list --json` uses **`pqkeep-list/1`**; existing `pqkeep-json/1` operations keep their no-archive-
paths contract. Exactly one object/line with common schema/command/ok/exit_code fields. Success
adds source (argument path), authentication=container_integrity, entries and summary. Each entry
has kind=file|directory, path and bytes (null for directory). Errors have only common fields and
error={code,kind,message}, without entries/internal names/success-authentication claims. Early
file/sandbox errors use the same list schema; argument parser errors remain stderr/exit2 without
JSON. Ignore field order/unknown fields. General API contracts remain #98, GUI remains #63.
See the linked bilingual design for stable test mappings and limits.
