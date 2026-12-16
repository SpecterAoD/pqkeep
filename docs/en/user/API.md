# REST API

**English** | [Deutsch](../../de/user/API.md)

## Overview

`pqkeep serve` starts a small HTTP API (HTTP/1.1, JSON). It is meant for access **from the same
machine** (default `127.0.0.1:8787`). The server stores nothing: generated keys are only returned in
the response. File and directory encryption is deliberately **not** available via the API (SPEC
section 4a).

The API is a cargo feature (`api`, on by default). `cargo build --no-default-features --features secret-alloc` builds a pure
CLI without network code (`secret-alloc` is required, see [memory hardening](../reference/MEMORY_HARDENING.md#allocator-requirement)).

## Start and token

```sh
pqkeep serve --init-token --token-file api.token   # show the token once, store only the hash
pqkeep serve --token-file api.token                # API on 127.0.0.1:8787
pqkeep serve --token-file api.token --bind 127.0.0.1:9000
```

- The token (`pqk1_…`, 256 random bits) is shown **only when it is created**. The file contains only
  its SHA3-256 hash (Linux: mode `0600`). `--force` replaces an existing file; the old token becomes
  invalid. The hash is not secret, but whoever can change the file can plant their own token: `serve`
  refuses a token file owned by another account or writable by other accounts (Linux: group/other
  write bits, except your own private group; Windows: access list), #129.
- Tokens from environment variables are deliberately unsupported (they easily end up in logs and
  process lists).
- Every request except `/v1/health` needs `Authorization: Bearer <token>`.
- The API is meant for scripts and programs, not browsers: requests with an `Origin` or
  `Sec-Fetch-Site` header are rejected with 403, and without `--allow-remote` so are foreign `Host`
  values (protection against DNS rebinding). A web page can therefore neither use the local API nor
  lock you out.
- Stop with Ctrl+C.

### Access over the network

Addresses other than localhost (for example `--bind 0.0.0.0:8787`) are accepted only with
`--allow-remote` and produce a warning. **TLS is not built in** – token and passphrases would
otherwise travel in clear text. For network access put a reverse proxy with TLS (for example Caddy,
nginx) in front and keep the API itself on `127.0.0.1`. Note: behind a proxy all requests look like
one address, so rate limit and lockout then apply to everyone together. `X-Forwarded-For` is ignored
on purpose (spoofable).

## Endpoints

### `GET /v1/health`

No authentication. Answer `200 {"status":"ok"}` – deliberately without a version.

### `POST /v1/validate`

Checks a passphrase (same rules as `pqkeep validate`).

```json
{ "passphrase": "…", "lang": "en" }
```

`lang` is optional (`de` default, `en`). Answer `200`:

```json
{ "strong": false, "entropy_bits": 41,
  "reasons": [ { "code": "too_short", "message": "too short: 8 characters, at least 16" } ] }
```

Every response – errors included – is padded to at least **300 ms** so the response time reveals
nothing about the structure of the passphrase.

Fixed codes: `too_short`, `too_long`, `missing_lowercase`, `missing_uppercase`, `missing_digit`,
`missing_special`, `control_character`, `repetition`, `sequence`, `keyboard_pattern`,
`blocklisted`, `dictionary_words`, `low_entropy`.

### `POST /v1/generate`

Generates a key and protects it with the passphrase (Argon2id).

```json
{
  "passphrase": "…",
  "algorithm": "ml-kem-768",
  "profile": "standard",
  "lang": "en",
  "metadata": { "name": "Max Muster", "organization": "Example Inc.",
                "company": null, "department": null, "account_type": null }
}
```

- `algorithm` (optional): `ml-kem-512`, `ml-kem-768` (default), `ml-kem-1024`, `ml-dsa-44`,
  `ml-dsa-65`, `ml-dsa-87`, `aes-256` – lowercase only.
- `profile` (optional): `standard` (256 MiB, default) or `hardened` (1 GiB).
- `metadata.name` is required; limits as in the CLI. Metadata is **not encrypted**, only protected
  against modification.

Answer `201`:

```json
{ "algorithm": "ML-KEM-768", "key_id": "…",
  "key_file": { … }, "public_key_file": { … } }
```

`key_file` is the content of a `*.key.json` (see [FORMAT.md](../reference/FORMAT.md)),
`public_key_file` that of a `*.pub.json` (for `aes-256`: `null`). Save both as files, for example
with `jq`:

```sh
curl -s -H "Authorization: Bearer $(cat token.txt)" -H 'Content-Type: application/json' \
  --data @request.json http://127.0.0.1:8787/v1/generate > response.json
jq .key_file response.json > max.key.json
jq .public_key_file response.json > max.pub.json
```

Weak passphrase → `422`:

```json
{ "error": "weak_passphrase", "entropy_bits": 41, "reasons": [ … ] }
```

## Errors

Errors are deliberately generic: `{"error":"<code>"}`, never with input data.

| Status | Code | Meaning |
|---|---|---|
| 400 | `bad_request` | Invalid JSON, unknown/missing fields, invalid values |
| 401 | `unauthorized` | Token missing or wrong (`WWW-Authenticate: Bearer`) |
| 403 | `forbidden` | Browser request (`Origin`/`Sec-Fetch-Site`) or foreign `Host` |
| 404 | `not_found` | Unknown path |
| 405 | `method_not_allowed` | Wrong method |
| 413 | `payload_too_large` | Body > 64 KiB |
| 415 | `unsupported_media_type` | `Content-Type` is not `application/json` |
| 422 | `weak_passphrase` | Passphrase too weak (only `/v1/generate`) |
| 429 | `too_many_requests` | Rate limit exceeded or client locked out |
| 500 | `internal` | Internal error (no details) |
| 503 | `busy` | Argon2 memory budget exhausted (`Retry-After: 5`) |

## Limits and protective measures

| Measure | Value |
|---|---|
| Body size | 64 KiB |
| Time for the headers (Slowloris) | 10 s |
| Maximum duration per connection | 30 s |
| Requests per connection | 1 (no keep-alive) |
| Concurrent connections | 64 (further ones are closed immediately) |
| Rate limit | 60 requests/minute per client (IPv6: per /64 network) |
| Lockout | 15 min after 5 wrong tokens; requests **without** a token do not count |
| Argon2 memory budget | 1024 MiB in total: 4 × `standard` or 1 × `hardened` at a time, otherwise 503 immediately |
| Sandbox (Linux) | After binding: no file access (Landlock), no new sockets, no `execve`/`fork`/`ptrace` (seccomp); `--no-sandbox` only for troubleshooting (with a warning) |
| Response headers | `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`; no CORS |

## Known limitations

- No built-in TLS (see above).
- Buffers of hyper/axum that hold the request body cannot be zeroed; the passphrase itself is zeroed
  after reading (see [MEMORY_HARDENING.md](../reference/MEMORY_HARDENING.md)).
- `hardened` can take longer than 30 s on slow machines; the connection is then closed, the
  computation runs to the end and holds its memory budget for that long.
- No request logging (no access logs either).
