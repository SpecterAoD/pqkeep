# Archive listing without extraction

**English** | [Deutsch](../../de/user/LIST.md)

`pqkeep list FILE.pqkf` shows, on explicit request, names, paths, kinds and file sizes after the
container has been completely verified. File contents are checked in a streaming fashion and discarded.
The program creates no output file and no temporary plaintext spool for this.

```
pqkeep list backup.pqkf
pqkeep list backup.pqkf --key backup.key.json --json
pqkeep --batch --passphrase-file /protected/passphrase list backup.pqkf --json
```

Passphrases are read hidden as with `decrypt`, via `--passphrase-stdin`, or from a protected passphrase
file; never as an argument or environment variable. `--factor-file` adds the access or the protected key
file where needed. A missing or superfluous factor is never silently ignored. One source per call; no
`--out`, no extraction.

**The listing contains confidential metadata.** It belongs only in outputs you chose explicitly, not in
automatic logs. Whoever redirects stdout stores this metadata in plain text themselves. The text output
quotes names; the columns are kind, bytes (`-` for a directory), path. The summary contains files,
directories, file bytes. The order is the order in the archive. Empty directories and empty files are
distinguished.

**Verified container integrity does not mean sender identity.** Anyone with a recipient's public key can
create a valid container. Sender signatures have existed since format v3 (#44,
[V3_SIGNED.md](../reference/V3_SIGNED.md)); the listing shows no identity and replaces neither signature
verification nor a backup manifest or restore test.

All chunks, content checksums, paths, conflicts, entry count, archive end and STREAM end are verified
before the library returns a result and the CLI prints names. With a wrong access, tampering, a read error
or the list limit there is no partial list. stdout is not an atomic transport: after a successful
verification a write/flush error can shorten the output; the exit code is then non-zero. With JSON, callers
must check the complete object **and** the exit code. On a later output error `ok`/`exit_code` in the
already written object may still describe the successful verification step; the real process exit then
shows the transfer error. No second JSON object is appended.

### Limits and compatibility

- File/directory containers of all formats v1–v4; stream containers (v4, `encrypt --stdin`) have no
  entries, the listing shows only the byte count there. No format migration.
- List limits: **10,000 entries and 16 MiB of summed UTF-8 path bytes**, in addition to the existing path
  rules. Exceeding them is an error, with no truncation or disk fallback. `check`/`decrypt` keep their
  previous limits and can still check/unpack larger valid archives.
- Content buffers are streamed; metadata and validation structures need further bounded memory; 16 MiB is
  no guarantee for the whole process memory. The entire content must be read; listing large archives can
  take correspondingly long.
- Existing source-path/TOCTOU, Argon2, memory-hardening and platform limits still apply. Linux: the
  existing sandbox with only the necessary read paths; Windows: no equivalent sandbox or new
  ACL/antivirus guarantee. No resume and no temporary data takeover.
- Exit codes as before: 0 success, 1 general error/list limit, 2 usage error/factor needed, 3 wrong
  access or cryptographic tampering. Parser errors stay classified accordingly.

### JSON contract

Only `list --json` uses **`pqkeep-list/1`**, because it deliberately shows archive paths. The existing
commands keep `pqkeep-json/1` and still show no archive content paths. One object/one line; common fields
`schema`, `command`, `ok`, `exit_code`. Success contains `source` (argument path),
`authentication: "container_integrity"`, `entries` and `summary`. An entry has `kind: "file" |
"directory"`, `path` and `bytes` (a number or `null` for a directory). On errors only the common envelope
and `error: {code, kind, message}`; no `entries`, no inner archive names and no success/authentication
claim. Early file/sandbox errors also use the list schema. Errors of the argument parser itself:
stderr/exit 2 without JSON as before. Field order is irrelevant; ignore unknown fields. The general
core/protocol contract remains #98, a GUI remains #63. Design/test mapping:
[LIST_DESIGN.md](../security/LIST_DESIGN.md).
