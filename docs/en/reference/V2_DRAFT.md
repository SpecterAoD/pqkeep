# Format v2: factor file and several recipients

> **Note (0.2.0):** PQKeep supports Linux only. Windows and desktop parts described here (context menu, dialogs, menu, `pqkeepw`) are frozen until after 1.0 and kept in the branch `archive/windows-desktop` ([ADR Linux server first](../development/ADR_LINUX_SERVER_FIRST.md)).

**English** | [Deutsch](../../de/reference/V2_DRAFT.md)

> **Approved draft; implemented in the Rust core. The factor file is usable from the command line**
> (`pqkeep factor`, `--factor-file`; 2026-11-13, #41), several recipients through repeated `--to` and
> `--with-passphrase` (2026-11-14, #47). For unsigned file/directory encryption without a v4 feature, one factorless slot
> uses v1 and a factor or multiple slots selects v2 (see [FILE_FORMAT.md](FILE_FORMAT.md)). One draft for U0 (#39, second factor) and
> U2 (#45, several recipients) so there is **one** format change instead of two. TPM/FIDO2 were moved to a
> research issue (#89); their numbers stay reserved.

## Goals

- **Factor file (U0):** opening needs the passphrase **and** a file with 32 random bytes. Whoever steals
  only the encrypted file cannot guess the passphrase offline.
- **Several recipients (U2):** one `.pqkf` for up to 64 public keys; each opens it with their own private
  key, no shared password.
- Both can be combined: one passphrase slot (optionally with the factor) plus recipients.

## Decisions (D1–D4) – confirmed by the maintainer on 2026-11-09 as proposed

| No. | Question | Decision | Rejected alternative |
|---|---|---|---|
| D1 | Recipient IDs in the header | **visible** (like v1): your own slot is found immediately | hidden: trial decryption of all slots (more privacy, up to 64 KEM operations) |
| D2 | Passphrase and recipients in one file | **allowed** (for example own slot + admin key) | separate: either passphrase or recipients |
| D3 | When is v2 written? | For unsigned file/directory encryption without a v4 feature: v2 with a factor or multiple slots, otherwise v1 | always v2 |
| D4 | Factor file with too open permissions (Linux) when reading | **reject** (like SSH for key files) | warn only |

## Factor file

- Exactly **32 raw bytes** from the OS CSPRNG, created by a command of its own; never recreated
  automatically.
- Reading: at most 33 bytes, regular files only (no links/devices), anything but exactly 32 → error.
- Created without overwriting, Linux `0600`. Windows: an ACL check is not possible without `unsafe`
  (limitation).
- No global "pepper", no hash of arbitrary files, no text processing.

## Keys and derivation

```text
D      = "PQKeep/file/v2\0" or "PQKeep/key/v2\0"
P      = UTF-8(NFKC(passphrase)),  F = factor file (32 bytes) or empty,  S = salt (32 bytes, 16..64 accepted)
B      = Argon2id v0x13(P, salt=S, secret=F, associated_data=D || "argon2\0", m, t, p, 32)
Wpass  = HKDF-SHA3-256(salt=S, IKM=B, info=D || "wrap/passphrase\0" || U8(factor), 32)
(ss,ct)= ML-KEM encapsulation to the recipient
Wrec   = HKDF-SHA3-256(salt=ct, IKM=ss, info=D || "wrap/recipient\0" || recipient ID[32], 32)
C      = new file key (32 bytes), wrapped per slot: AES-256-GCM(W, nonce_i, C, WrapAAD(i))
```

KDF limits as in v1 (64 MiB–1 GiB, t 3–10, p 1–16), checked before the derivation. Argon2id secret and
associated data are defined in RFC 9106; our crate supports both (AD ≤ 32 bytes).

## `.pqkf` v2 layout

```text
M  = "PQKFENC\0" || U16(2) || U8(content 1/2) || U32(65536) || nonce_prefix[7] || U8(n) || slot_1..n
Passphrase slot = U8(1) || U8(factor 0/1) || U32(m) U32(t) U32(p) || U8(len S) || S || nonce[12]
Recipient slot  = U8(2) || U8(kem 1/2/3) || ID[32] || KEM ciphertext (768/1088/1568) || nonce[12]
reserved        = U8(3) TPM, U8(4) FIDO2  → "not supported" in v2
H  = M || wrap_1..n (48 bytes each)
WrapAAD(i)   = D || "aad/wrap\0" || L(M) || U8(i)
Stream AAD   = SHA3-256(H)        (as v1; followed by the unchanged STREAM archive content)
```

Numbers are little endian, `L(x)` = U32 length + bytes. Rules: 1–65 slots; at most one passphrase slot,
only in first place; at most 64 recipients with **strictly ascending ID** (canonical, no duplicates);
header ≤ 256 KiB (64 recipients with ML-KEM-1024 ≈ 105 KiB). Each wrap binds the whole M and its index;
the content binds the header including **all** wraps – a slot can neither be removed nor swapped without
opening failing.

## Key file `*.key.json` v2

Only with a factor file (D3). Fields as v1, `format_version: 2`, additionally `kdf.factor: "file-32"`.
Header encoding as v1 with version 2 and an appended factor byte; the AES-256-GCM key = Wpass with
`D = "PQKeep/key/v2\0"`, that is HKDF-SHA3-256(S, B, `PQKeep/key/v2\0wrap/passphrase\0` || U8(factor)) –
the same derivation as for the passphrase slot, separated only by the domain (reference and test values
V07). A v1 reader rejects v2, a v2 reader reads v1 unchanged.

Refinement during implementation (2026-11-13, #40) – `L64(x)` = U64 length + bytes as in the v1 header:

```text
Header = as v1 (FORMAT.md) with U32(2) as version ‖ U8(1)                       (1 = factor file)
AAD    = "PQKeep/key/v2\0" ‖ "aad/key\0" ‖ L64(algorithm) ‖ U32(m) U32(t) U32(p) ‖ L64(S) ‖ L64(header)
```

- `format_version` 1 with `kdf.factor`, version 2 without the field or with a value other than
  `"file-32"`: invalid (`kdf_factor`); other versions: "not supported". Version and factor are bound to
  the derivation and the AAD – a file cannot be rewritten from v2 to v1 (or the other way round).
- The already published v1 readers (0.1.0-beta.1/-beta.2) reject a v2 key file already at the unknown
  field `kdf.factor` and therefore report "invalid JSON" instead of "not supported". It is rejected in
  every case; only the message is less precise than intended above.

## Compatibility and errors

| Case | Result |
|---|---|
| v1 file | existing path, unchanged |
| v1 and a factor file given | error (the factor is never silently ignored) |
| v2 with factor, factor file missing | error **before** Argon2id |
| wrong passphrase/factor file/wrong key, tampering | uniformly "decryption failed", no output |
| reserved/unknown slot type, unknown version | "not supported" before any derivation |
| own key not among the recipients | clear message before decapsulation (D1) |
| REST API | factor and several recipients are not offered there |

## Threat model (addendum)

- Factor file: protects against offline guessing of the passphrase **as long as F is not stolen too**.
  Keeping F next to the encrypted file removes the protection. Losing F = data loss.
- Several slots: the **weakest** slot determines security; the passphrase rules apply unchanged.
  "Removing" a recipient means re-encrypting; old copies stay readable for them.
- Visible IDs (D1) reveal which keys a file is intended for and link files.

## Follow-up steps

Implementation: #40 (U0-2 core), #41 (U0-3 CLI/sandbox), #46 (U2-2 core), #47 (U2-3 CLI repeated `--to`)
with plans of their own; test catalogue: [V2_TESTS.md](V2_TESTS.md). Format v3 (#44) adds an optional
sender signature to v2: [V3_SIGNED.md](V3_SIGNED.md).
