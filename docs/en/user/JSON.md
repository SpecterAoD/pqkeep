# Machine-readable output and exit codes

Exit codes and JSON schema are a **stable interface**: incompatible changes only come with a new
schema identifier.

## Exit codes

| Code | `kind` | Meaning |
|---|---|---|
| 0 | `ok` | success |
| 1 | `error` | e.g. file missing, not a key file, input/output error |
| 2 | `usage` | wrong arguments, or missing input with `--batch` |
| 3 | `decrypt_failed` | wrong passphrase or key **or** tampering, deliberately not distinguished |
| 4 | `weak_passphrase` | new passphrase does not meet the rules |
| 5 | `target_exists` | output exists already |
| 6 | – | reserved |
| 7 | `invalid_signature` | `pgp verify` |
| 8 | `unprotected_target` | secret output would be readable by others |

## `inspect --json`

`pqkeep inspect FILE --json` prints exactly one JSON object on one line. Only `inspect` offers JSON.

**Envelope:** `schema` (`pqkeep-json/1`), `command`, `ok` (`true` exactly for exit code 0) and
`exit_code` (equal to the real exit code). On failure there is also
`"error": {"code", "kind", "message"}`; `code` and `kind` are stable, `message` follows `--lang`.

**Key file:**

| Field | Content |
|---|---|
| `file` | the file given |
| `type` | `key_file` |
| `algorithm`, `key_id`, `created_utc` | as in the [container](../reference/FORMAT.md) |
| `metadata` | `name`, `organization`, `company`, `department`, `account_type`; `null` if not set |
| `kdf` | `memory_kib`, `iterations`, `parallelism` |
| `warnings` | list of texts |

`inspect` does not need the passphrase and therefore does **not** authenticate the file.

Errors in the arguments themselves are reported by the parser as text on stderr with exit code 2,
without JSON. The order of fields is not fixed; please ignore unknown fields, because new ones may be
added without a new schema identifier. The output contains no secrets.
