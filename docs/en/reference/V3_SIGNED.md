# Format v3: sender signature inside `.pqkf`

> **Note (0.2.0):** PQKeep supports Linux only. Windows and desktop parts described here (context menu, dialogs, menu, `pqkeepw`) are frozen until after 1.0 and kept in the branch `archive/windows-desktop` ([ADR Linux server first](../development/ADR_LINUX_SERVER_FIRST.md)).

**English** | [Deutsch](../../de/reference/V3_SIGNED.md)

> Implements #44 (SPEC section 9, U1 – "extension for `.pqkf`"), SPEC v2.18. Until now a `.pqkf`
> proves that its content is unchanged, but not **who** encrypted it: in recipient mode anyone with the
> public key can create valid files. Format v3 optionally embeds the sender's ML-DSA-87 signature in the
> container. Unsigned files stay v1 or v2, **byte for byte as before**.

## Decisions

| No. | Question | Decision | Rejected alternative |
|---|---|---|---|
| S1 | Where is the signature? | **at the end of the file** (fixed length 4627 bytes); the sender's key is in the header | signature in the header: that would need two passes or seeking back in the file |
| S2 | What is signed? | the **whole header** (all slots, all wraps, sender key) **and the whole encrypted content** | plaintext only: verifying possible only after decrypting, recipient list not bound |
| S3 | Protection against removing the signature | version **3** and the sender key are in the header; the header enters **every** chunk through the stream AAD | a marker only at the end: could be cut off |
| S4 | Same content for all recipients | **key commitment** `commit = SHA3-256(domain ‖ file key)` in the header, checked after unwrapping | without it: a malicious sender could give recipients different file keys and thus different plaintexts (AES-GCM does not bind the key) |
| S5 | The sender's public key | **completely in the header** (2592 bytes): verifying without an extra file; key ID and fingerprint are shown | key ID only: verifying would always need a `*.pub.json` |
| S6 | Invalid signature | **error, no output** (like tampering) | warning only |
| S7 | When is v3 written? | **only with `--sign-with`**; otherwise v1/v2 unchanged (D3) | always v3 |
| S8 | Algorithm | **ML-DSA-87** only (ID 1), context `PQKeep/pqkf-sig/v1`, "hedged" like `.pqsig` | ML-DSA-44/65 or hybrid signatures (later via #275) |

## Layout

```text
M  = "PQKFENC\0" ‖ U16(3) ‖ U8(content 1/2) ‖ U32(65536) ‖ nonce_prefix[7] ‖ U8(n) ‖ slot_1..n
     ‖ U8(algorithm = 1) ‖ public_key[2592] ‖ commit[32]
H  = M ‖ wrap_1..n (48 bytes each)
File = H ‖ C ‖ Σ
C  = STREAM ciphertext as in v1/v2 (chunks of 64 KiB + tag, end marker in the last chunk)
Σ  = ML-DSA-87 signature (exactly 4627 bytes), then end of file

Slots, wraps, WrapAAD(i) and derivations: unchanged from v2 (V2_DRAFT.md); M now contains
version 3 and the sender block, so every WrapAAD changes.
Stream AAD = SHA3-256(H)
commit     = SHA3-256("PQKeep/file/v3\0commit\0" ‖ file key)
Message    = "PQKeep/file/v3\0sig\0" ‖ SHA3-512(H) ‖ SHA3-512(C) ‖ U64(length of C)
Σ          = ML-DSA-87.Sign(secret key, message, context "PQKeep/pqkf-sig/v1")
Key ID     = SHA3-256(public_key)   (as for *.pub.json and .pqsig)
```

Rules: all v2 rules for slots (1–65, passphrase at most once and first, recipients strictly
ascending); algorithm ≠ 1 → "not supported"; header ≤ 256 KiB. The length of C results from file size
− length of H − 4627; if the file is shorter it is invalid.

## Flow

**Encrypting:** unlock the sender key (ML-DSA-87, `*.key.json`) → new file key → `commit` → header with
sender block → write the stream while computing SHA3-512(C) → sign, cross-check immediately → append Σ
→ publish atomically (as before, never overwrite).

**Decrypting and `check`:** read the header → unwrap the file key as in v2 → check `commit` (comparison
without early exit; mismatch = "decryption failed") → read C exactly up to the computed length, decrypt
and hash it → read Σ, check end of file → verify the signature → only then is the output published.
Result: the sender's key ID.

**Without a terminal:** if the file itself gets a passphrase, the signing key needs a source of its
own: `--sign-passphrase-file <file>` (rules as `--passphrase-file`, #286). Without this option that is a
usage error; for recipients (`--to`) the usual passphrase source suffices.

**`inspect`:** shows that the file is signed and the sender's key ID/fingerprint – explicitly
**unverified** (no content is read). Verification happens with `check` or when decrypting.

## Compatibility and errors

| Case | Result |
|---|---|
| unsigned file (v1/v2) | unchanged, byte for byte |
| v3 file with 0.1.0-beta.1 to -beta.3 | "not supported" (unknown version) – never silently unverified |
| signature removed or truncated | the stream ends at the wrong place → "decryption failed", no output |
| signature altered, other sender entered, content or header altered | error, no output |
| data appended after Σ | error, no output |
| v3 rewritten to v2 (sender block removed) | header and thus stream AAD change → "decryption failed" |
| `commit` does not match the file key | "decryption failed" |
| `--signer <pub.json>` given, file unsigned or another sender | error (exit code 7), no output |
| sender key is not ML-DSA-87 | "not supported" |

## What the signature proves – and what it does not

- **Proves:** the holder of the private key with the displayed key ID created exactly this file – with
  exactly these recipients – and nothing has changed since. Forwarding to other recipients under their
  name is not possible (the recipient list is signed).
- **Does not prove who that holder is:** confirm the fingerprint through a second channel or require
  `--signer <sender.pub.json>` when decrypting.
- A recipient can decrypt the content and re-encrypt it **under their own name**; that is true of any
  encryption and not a flaw of the format.
- Not a qualified electronic signature under eIDAS; no trusted timestamp.
- The visible sender ID reveals (like the recipient IDs, D1) who a file comes from.

## Scope

- `.pqsig` (detached signature of arbitrary files) stays unchanged.
- Stream mode (#83) and the privacy options (#316): common format draft v4 ([V4_DRAFT.md](V4_DRAFT.md)),
  which reuses this sender block. The hidden sender (v4, `HIDDEN_SENDER`) uses the same key and context
  but signs header, plaintext hash and lengths in the trailer instead of the ciphertext.
- Whether a sender is trusted is decided later by the contacts directory (#105/#107).
- Crypto policy and suite migration (#275/#276): the algorithm ID in the sender block is intended for
  that; further algorithms only with a format change of their own.
- Menu and context menu (#287): an optional question "Sign as sender?" when encrypting; after decrypting,
  terminal and completion window name the verified sender. With passphrase protection both password
  windows write into the same pipe to the child process one after the other – the context menu process
  never sees a passphrase.
- The REST API does not offer the signature (it deliberately offers no file encryption).
