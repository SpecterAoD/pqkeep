# Machine-readable output and exit codes

**English** | [Deutsch](../../de/user/JSON.md)

With `--json`, `encrypt`, `decrypt`, `check`, `inspect` and `verify` print their result as **exactly one JSON object** on
stdout (one line); so do `encrypt` and `decrypt`. Exit codes and schema are a
**stable interface**: incompatible changes only come with a new schema identifier.

**Exit codes:** 0 `ok`; 1 `error` (e.g. file missing, not a pqkeep file, I/O); 2 `usage` (arguments,
missing input with `--batch`, factor file missing/superfluous); 3 `decrypt_failed` (wrong
passphrase/key/factor file **or** tampering, deliberately indistinguishable); 4 `weak_passphrase`;
5 `target_exists`; 6 `no_windows` (reserved: formerly context menu, no longer issued); 7 `invalid_signature` (`verify`);
8 `unprotected_target` (secret target lacks effective private permissions; no interactive prompt
in JSON mode, use a private target or explicitly pass `--allow-unprotected-target`).

**Envelope (schema `pqkeep-json/1`):** `schema`, `command`, `ok` (`true` exactly for exit code 0),
`exit_code` (equal to the real exit code). If a command fails as a whole, there is also
`"error": {"code", "kind", "message"}`; `code`/`kind` are stable, only `message` follows `--lang`.
**Exception:** errors in the arguments themselves are reported by the parser as text on stderr with
exit code 2, without JSON. The passphrase prompt still uses the terminal (or `--passphrase-stdin`,
`--passphrase-file`); stdout contains only the JSON. Field order is not fixed; please ignore unknown
fields (new fields may be added without changing the schema identifier). **No secrets** and no paths
from encrypted archive contents – only the given files, counters and header data.

**`check --json`:** `results` (per source: `source`, `ok`, then `files`, `directories`, `bytes`,
`signer` – key ID of the **verified** sender of a signed file (format v3, #44) or `null` – or `error`)
and `summary` (`total`, `ok`, `failed`); `exit_code` is the first error of the list.

**`inspect --json`:** public key (`type: "public_key"`, `algorithm`, `key_id`, `created_utc`,
`metadata` with `null` for missing values); key file (`type: "key_file"`, same fields plus `kdf`,
`factor_required`, `warnings`); encrypted file (`type: "encrypted_file"`, `format_version` 1–4, `content` (`file`/`directory`/`stream`), `padded` (v4 padding), anonymous slots as `{"kind":"anonymous_recipient","algorithm":"ML-KEM-1024","experimental":true}`,
`slots` with `kind` `passphrase` – `kdf`, `factor_required` – or `recipient` – `algorithm`,
`recipient_id`; `signer` for v3 `{"key_id":…,"verified":false}` – header only, **unverified** – for a
hidden sender (v4) `{"hidden":true,"verified":false}` without key ID, else `null`). Always `file` as well.

**`verify --json`:** valid → `"valid": true`, `signer` (`key_id`, `name`), `created_utc` (claimed by
the signer, not trusted), exit 0; invalid → `"valid": false`, `signer_matches`, exit 7. Always `file`.

**`encrypt --json`, `decrypt --json`:** `results` per created target (`source`, `target`, `ok`, then
`files`, `directories`, `bytes`, `skipped` – a count, no paths – or `error`) and `summary`. For a
container (`encrypt` with several sources and `--out`) `source` is a **list**; with `encrypt --stdin` it is
`"-"` (`--json` not together with `--stdout`). Several entries only
with `encrypt --each` and `decrypt` with several files; every file is processed even if one fails and
`exit_code` is the first error. If the command fails as a whole (one source, container, weak or wrong
passphrase, existing target with one source) there is only `error`, no `results`.

## Archivliste: separates Schema / Archive listing: separate schema

Only the explicit `list --json` command uses `pqkeep-list/1`, deliberately revealing archive
paths after full verification. Existing `pqkeep-json/1` commands and their no-archive-path contract
remain unchanged. Success adds source, authentication=container_integrity, entries (kind/path/bytes,
null bytes for directory) and summary (files/directories/bytes), plus the common envelope.
Errors have only envelope/error, no entries/authentication claim; early file/sandbox errors use
this schema too. Argument parser errors remain stderr/exit2. For output errors the actual process
exit is authoritative: an already written success object cannot be withdrawn. Check both object
and process status; no second JSON object is appended. No sender identity claim. See LIST.md.
