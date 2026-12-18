# Test catalogue v2

> **Note (0.2.0):** PQKeep supports Linux only. Windows and desktop parts described here (context menu, dialogs, menu, `pqkeepw`) are frozen until after 1.0 and kept in the branch `archive/windows-desktop` ([ADR Linux server first](../development/ADR_LINUX_SERVER_FIRST.md)).

**English** | [Deutsch](../../de/reference/V2_TESTS.md)

Cross-cutting attack/platform evidence and open boundaries: [QA matrix](../security/ATTACK_TEST_MATRIX.md).
V/C/U IDs remain authoritative here; documenting a case does not establish execution.

Catalogue for [V2_DRAFT.md](V2_DRAFT.md). `reference` = executable Python reference in
`tests/test_v2_*.py` (runs in CI on Linux and Windows); `core` = implemented in the Rust core and
checked in `tests/*.rs` or – for the U cases – via the command line; `planned` = **not implemented yet**, belongs to the named
follow-up issue. Reference tests check encoding and rules, not the security of a Rust
implementation.

| ID | Case | Expected | Phase | Status |
|---|---|---|---|---|
| V01 | Accesses: passphrase with/without factor, recipient 512/768/1024, invalid values | exact bytes, rejection | #39 | reference |
| V02 | Header M with one access | exact bytes | #39 | reference |
| V03 | 0 accesses, 2× passphrase, passphrase not first, unsorted, duplicate, type 3/4/unknown | rejection | #39 | reference |
| V04 | 64/65 recipients, header limit 256 KiB inclusive, wrong envelope count | limit inclusive, otherwise rejection | #39 | reference |
| V05 | Envelope AAD: index, domain, every byte of M | different AAD each time | #39 | reference |
| V06 | Stream AAD: every byte of every envelope | different AAD each time | #39 | reference |
| V07 | HKDF-SHA3-256 passphrase (file/key × factor 0/1) and recipient | independent expected values | #39 | reference |
| V08 | Argon2 AD ≤ 32 bytes, domains separate from v1, all info values distinct | satisfied | #39 | reference |
| V09 | Factor file 0/31/32/33/4096 bytes | exactly 32 only | #39 | reference |
| V10 | Catalogue unique, every `reference` row has a test, links valid | satisfied | #39 | reference |
| C01 | Argon2id with secret F and AD, real minimum parameters | independent vector (argon2pure) + RFC 9106 | #40 | core |
| C02 | Envelopes and content: AES-256-GCM vectors incl. AAD | independent vectors, not only a round trip | #40 | core |
| C03 | Factor file missing/wrong/too large/link/device/too open permissions (D4) | error before Argon2id, never recreated | #40 | core |
| C04 | any header/envelope/stream byte changed, access removed/swapped | opening fails, no output | #40/#46 | core |
| C05 | Truncation at every header position, lengths up to u32::MAX, 256 KiB budget | bounded parser, no panic | #40/#46 | core |
| C06 | v1↔v2 matrix, downgrade attempts, D3 (v1 where possible) | as the compatibility table | #40 | core |
| C07 | Key file v2: all algorithms, wrong factor, every field changed, version rewritten | seed unchanged, independent vector, opening fails | #40 | core |
| C08 | 1/2/64 recipients of mixed KEM levels, own key missing | everyone can open, clear message | #46 | core |
| C09 | Fuzzing JSON/binary parser v2 | no panic, bounded memory | #40/#46 | core |
| U01 | CLI: `--factor-file`, create factor file (`pqkeep factor`), repeated `--to`, DE/EN help | unambiguous operation | #41/#47 | core |
| U02 | Sandbox: factor file readable, nothing else extra | minimal Landlock permissions | #41 | core |
| U03 | Secrets not in argv/environment/logs, API rejects v2 options | no disclosure | #41 | core |

## Execution

```sh
python3 -m unittest discover -s tests -p 'test_v2_*.py' -v
```

V07 expected values were computed independently with
`cryptography` 41.0.7; the tests use only the standard library. C01: expected values in
`tests/kat/v2_argon2id.json`, generated once with `scripts/v2_argon2_vectors.py` (`argon2pure`, not part
of CI) and checked in `tests/crypto_v2_kat.rs`; C02: independent wrap in `tests/crypto_v2_kat.rs` and a
whole v2 file built without the Rust code (`tests/kat/v2_content.json` from
`scripts/v2_content_vector.py`, Python `cryptography`) that `tests/files_v2_kat.rs` must open; C03:
`tests/crypto_factor.rs`; C04: `tests/files_v2_tamper.rs`; C06 and C08: `tests/files_v2_roundtrip.rs`
(encrypting/decrypting in the core, no CLI yet). C07 and C06 for the key file: `tests/envelope_v2.rs` plus a `*.key.json` v2 built without the
Rust code (`tests/kat/v2_keyfile.json` from `scripts/v2_keyfile_vector.py`) that `tests/envelope_v2_kat.rs` must unlock and write back
byte-identically; header and AAD also in the Python reference (`test_C07_…`). That the released v1 readers reject v2 is not checked
automatically (see V2_DRAFT.md: message "invalid JSON"). The header (V01–V06) is rebuilt byte-exactly in the Rust core
(`tests/files_v2_header.rs`, expected values shared with `test_V02_shared_digests`); C05:
`tests/files_v2_header_limits.rs`. C09: fuzz targets `pqkf_header_v2` (binary parser) and `keyfile_parse` (JSON, versions 1 and 2) in CI, plus a
fixed pass (every truncation, single-byte changes) in `tests/envelope_v2_kat.rs`. No real secrets are committed; the C02 and C07 vectors contain
public test bytes only. U01 (factor file part: `pqkeep factor`, `--factor-file`, messages, help DE/EN), U02 and U03: `tests/cli_factor.rs`;
U02 also the permission list itself in `src/cli/access_tests.rs`; U03 also `tests/api_generate.rs` (the API rejects unknown fields such as
`factor_file`). Menu, guided flow and context menu (U01): which questions are asked and which arguments are passed on is checked in
`src/cli/factor_ui_tests.rs`, `src/cli/guide/keygen_tests.rs` and `src/cli/guide/mod_tests.rs`; the windows themselves are checked by
hand. U01 (repeated `--to`, #47: 2 and 64 recipients, foreign key, duplicates, 65, wrong key kind, v1 for a single
recipient, `--with-passphrase` with factor file, `--each`, help DE/EN): `tests/cli_recipients.rs`, plus
`src/cli/recipients_tests.rs` and the sandbox permissions in `src/cli/access_tests.rs`; menu and context menu: collecting loop in
`src/cli/recipients_ui_tests.rs`, windows with two recipients in `tests/cli_context_dialog.rs`.
