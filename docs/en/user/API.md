# REST API

**English** | [Deutsch](../../de/user/API.md)

`pqkeep serve` starts a small HTTP API (HTTP/1.1, JSON) meant for access **from the same
machine** (default `127.0.0.1:8787`). The server stores nothing: generated keys are only returned
in the response. File and directory encryption is deliberately **not** available via the API.
The API is a cargo feature (`api`, on by default); `cargo build --no-default-features` builds a
pure CLI without network code.

**Start and token:** `pqkeep serve --init-token --token-file api.token` shows the token
(`pqk1_…`, 256 random bits) **once** and stores only its SHA3-256 hash (Linux mode `0600`);
`--force` replaces an existing file and invalidates the old token. Then
`pqkeep serve --token-file api.token [--bind 127.0.0.1:9000]`. Every request except
`/v1/health` needs `Authorization: Bearer <token>`. Tokens from environment variables are
deliberately unsupported. Stop with Ctrl+C. The API is meant for scripts and programs, not
browsers: requests with an `Origin` or `Sec-Fetch-Site` header get 403, and without
`--allow-remote` so do foreign `Host` values (DNS rebinding) – a web page can neither use the
local API nor lock you out.

**Network access:** non-loopback addresses require `--allow-remote` and print a warning. **No
built-in TLS** – put a reverse proxy with TLS in front and keep the API on `127.0.0.1`. Behind a
proxy all requests share one address, so rate limit and lockout apply to all of them together;
`X-Forwarded-For` is ignored on purpose (spoofable).

**Endpoints:**

- `GET /v1/health` – no authentication, `200 {"status":"ok"}`, deliberately without version.
- `POST /v1/validate` – body `{"passphrase": "…", "lang": "de"|"en"}` (`lang` optional, default
  `de`); answer `200 {"strong", "entropy_bits", "reasons": [{"code", "message"}]}`. Every response,
  errors included, is padded to at least **300 ms** so timing reveals nothing about the
  passphrase. Reason codes are listed in the German section.
- `POST /v1/generate` – body `{"passphrase", "algorithm"?, "profile"?, "lang"?, "metadata":
  {"name", "organization"?, "company"?, "department"?, "account_type"?}}`; algorithms as in the
  CLI (lowercase, default `ml-kem-768`), profile `standard` (256 MiB, default) or `hardened`
  (1 GiB). Answer `201 {"algorithm", "key_id", "key_file", "public_key_file"}` – the contents
  of `*.key.json` and `*.pub.json` (`null` for `aes-256`). Metadata is **not encrypted**, only
  integrity-protected. Weak passphrase → `422 {"error":"weak_passphrase", "entropy_bits",
  "reasons"}`.

**Errors** are generic `{"error":"<code>"}` without input data; status codes and codes as in the
table above (400 `bad_request`, 401 `unauthorized`, 403 `forbidden`, 404, 405, 413, 415, 422, 429
`too_many_requests`, 500 `internal`, 503 `busy` with `Retry-After: 5`).

**Limits:** body 64 KiB; header read 10 s; 30 s per connection; one request per connection; 64
concurrent connections (more are closed immediately); 60 requests/minute per client (IPv6 per
/64); lockout for 15 min after 5 wrong tokens (requests without a token do not count); Argon2 memory budget 1024 MiB in total (4 ×
`standard` or 1 × `hardened` at a time, otherwise 503 immediately); security headers as listed
above; no CORS. Sandbox (Linux): after binding no file access (Landlock), no new sockets, no
`execve`/`fork`/`ptrace` (seccomp); `--no-sandbox` only for troubleshooting (with a warning).

**Known limitations:** no built-in TLS; hyper/axum buffers holding the request body cannot be
zeroed (the passphrase itself is zeroed after reading); `hardened` may exceed 30 s on slow
machines – the connection is then closed while the computation finishes and holds its budget;
no request logging at all.
