# Format v3: sender signature inside `.pqkf`

**English** | [Deutsch](../../de/reference/V3_SIGNED.md)

> Implements #44 (SPEC section 9, U1 – "extension for `.pqkf`"), SPEC v2.18. Until now a `.pqkf`
> proves that its content is unchanged, but not **who** encrypted it: in recipient mode anyone with the
> public key can create valid files. Format v3 optionally embeds the sender's ML-DSA-87 signature in the
> container. Unsigned files stay v1 or v2, **byte for byte as before**.

**Decisions:** S1 the signature is at the **end of the file** (fixed 4627 bytes), the sender's key in the
header (a signature in the header would need two passes or seeking back); S2 the **whole header** (all
slots, wraps, sender key) **and the whole ciphertext** are signed (plaintext only would need decryption to
verify and would not bind the recipient list); S3 version **3** and the sender key are in the header,
which enters **every** chunk through the stream AAD, so the signature cannot be stripped; S4 a **key
commitment** `commit = SHA3-256(domain ‖ file key)` in the header, checked after unwrapping, so a
malicious sender cannot give recipients different file keys and thus different plaintexts (AES-GCM is
not key-committing); S5 the sender's **full public key** (2592 bytes) is in the header, so verifying needs
no extra file; key ID and fingerprint are shown; S6 an invalid signature is an **error, no output**; S7 v3
is written **only with `--sign-with`**, otherwise v1/v2 unchanged (D3); S8 **ML-DSA-87** only (ID 1),
context `PQKeep/pqkf-sig/v1`, hedged as for `.pqsig`.

**Layout:** see the code block above – `M` as in v2 with version 3 plus the sender block (algorithm,
public key, commitment); file = `H ‖ C ‖ Σ`; slots, wraps, wrap AAD and derivations unchanged from v2
(`M` now differs, so every wrap AAD differs); stream AAD = SHA3-256(H); message =
`"PQKeep/file/v3\0sig\0" ‖ SHA3-512(H) ‖ SHA3-512(C) ‖ U64(len C)`; key ID = SHA3-256(public key). All v2
slot rules apply; algorithm ≠ 1 is unsupported; header ≤ 256 KiB; the length of C is file size − len(H) −
4627.

**Flow:** encrypting – unlock the sender key, new file key, commitment, header with sender block, stream
while hashing C, sign and cross-check, append Σ, publish atomically. Decrypting and `check` – read the
header, unwrap as in v2, check the commitment (no early exit), read C exactly up to the computed length
while decrypting and hashing, read Σ and require end of file, verify; only then is the output published.
`inspect` shows that the file is signed and the sender's key ID/fingerprint, explicitly **unverified**.
Without a terminal, a file that gets its own passphrase needs a separate source for the signing key:
`--sign-passphrase-file <file>` (rules as `--passphrase-file`, #286); otherwise this is a usage error.

**Compatibility:** see the table above – unsigned files unchanged; v3 files are "unsupported" in
0.1.0-beta.1 to -beta.3 (never silently unverified); stripped, truncated, altered or appended data,
another sender, rewriting v3 to v2 or a wrong commitment all fail without output; `--signer` with an
unsigned file or another sender fails (exit code 7); a non-ML-DSA-87 sender key is unsupported.

**What the signature proves:** the holder of the private key with the shown key ID created exactly this
file for exactly these recipients and nothing changed since; forwarding to other recipients under the
sender's name is impossible (the recipient list is signed). It does **not** prove who that holder is
(confirm the fingerprint or require `--signer`). A recipient can decrypt and re-encrypt under their own
name (inherent to any encryption). Not an eIDAS signature, no trusted timestamp. The visible sender ID
reveals who a file comes from.

**Scope:** `.pqsig` stays; stream mode (#83) and the privacy options (#316) share format draft v4 ([V4_DRAFT.md](V4_DRAFT.md)), which reuses the sender block (the hidden sender, v4 `HIDDEN_SENDER`, uses the same key and context but signs header, plaintext hash and lengths in the trailer instead of the ciphertext); trust decisions belong to the
contacts directory (#105/#107); the algorithm ID is ready for the crypto policy (#275/#276); not offered
via the REST API (it deliberately offers no file encryption). Menu and context menu (#287) ask
"Sign as sender?" when encrypting and name the verified sender after decrypting; with passphrase
protection both password windows write into the same pipe to the child – the context menu process
never sees a passphrase.
