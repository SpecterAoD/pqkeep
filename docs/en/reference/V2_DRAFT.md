# Format v2: factor file and several recipients

**English** | [Deutsch](../../de/reference/V2_DRAFT.md)

> **Approved draft; implemented in the Rust core. The factor file is usable from the command line**
> (`pqkeep factor`, `--factor-file`; 2026-11-13, #41), several recipients through repeated `--to` and
> `--with-passphrase` (2026-11-14, #47). Without these options the command line still writes v1 only. One draft for U0 (#39, second
> factor) and U2 (#45, several recipients) so there is **one** format change instead of two. TPM/FIDO2 (#89)
> moved to a research issue; their numbers stay reserved.

**Goals:** factor file – open only with passphrase **and** a 32-byte random file (stealing the encrypted
file alone allows no offline guessing); several recipients – one `.pqkf` for up to 64 public keys, each
opens with their own private key; both combinable (one passphrase slot, optionally with factor, plus
recipients).

**Decisions D1–D4 (confirmed by the maintainer on 2026-11-09 as proposed):** D1 recipient IDs **visible** (as v1) vs. hidden with trial
decryption; D2 passphrase and recipients in one file **allowed**; D3 write v2 **only when needed** (factor or
several slots), else v1 so older versions can read; D4 factor file with too open permissions (Linux)
**rejected** (like SSH) vs. warning only.

**Factor file:** exactly 32 raw CSPRNG bytes, created by an explicit command, never recreated; read at most
33 bytes, regular files only, anything but exactly 32 fails; created without overwrite, Linux `0600`; Windows
ACL checks impossible without `unsafe` (limitation); no global pepper, no hashing of arbitrary files.

**Derivation and layout:** as in the code blocks above – Argon2id with RFC 9106 secret F and associated
data, HKDF-SHA3-256 per slot type with domain separation, one file key C wrapped per slot with AES-256-GCM.
Header `M` lists 1–65 slots (passphrase first and at most once; at most 64 recipients with strictly
ascending IDs), types 3/4 reserved (TPM/FIDO2, unsupported in v2), header ≤ 256 KiB. Each wrap binds the
whole M and its index; the stream binds the header with **all** wraps – slots cannot be removed or swapped.

**Key file v2:** only with a factor file; v1 fields, `format_version: 2`, `kdf.factor: "file-32"`, header
encoding as v1 with version 2 plus factor byte; AES-256-GCM key = Wpass with `D = "PQKeep/key/v2\0"`
(same derivation as the passphrase slot, separated by the domain only; reference and vectors V07). v1 readers reject v2, v2 readers read v1 unchanged.
Refined during implementation (2026-11-13, #40; see the code block above): the header is the v1 header with
version 2 plus a factor byte 1; AAD = domain ‖ `"aad/key\0"` ‖ algorithm ‖ KDF parameters ‖ salt ‖ header
(U64 length prefixes as in the v1 header). Version 1 with `kdf.factor`, or version 2 without it or with
another value, is invalid; other versions are unsupported; a file cannot be rewritten from v2 to v1 or back.
The released v1 readers (0.1.0-beta.1/-beta.2) reject a v2 key file at the unknown field `kdf.factor` and
therefore report "invalid JSON" rather than "unsupported" – rejected either way, only the message is less
precise than intended above.

**Compatibility:** see the table above (v1 unchanged; factor never silently ignored; missing factor fails
before Argon2id; uniform "decryption failed"; reserved/unknown types unsupported before derivation; clear
message if your key is not a recipient; not offered via the REST API).

**Threat model:** the factor file protects against offline guessing only while it is not stolen too; losing
it loses the data. With several slots the **weakest** slot defines security; removing a recipient means
re-encrypting. Visible IDs reveal and link recipients.

**Next:** implementation in #40, #41, #46, #47 with their own plans; test catalogue: [V2_TESTS.md](V2_TESTS.md).

**Format v3 (#44):** v2 plus an optional sender signature – [V3_SIGNED.md](V3_SIGNED.md). / v2 plus optionale Absender-Signatur.
