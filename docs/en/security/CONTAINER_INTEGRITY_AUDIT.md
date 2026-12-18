# Container integrity (#335)

> **Note (0.2.0):** PQKeep supports Linux only. Windows and desktop parts described here (context menu, dialogs, menu, `pqkeepw`) are frozen until after 1.0 and kept in the branch `archive/windows-desktop` ([ADR Linux server first](../development/ADR_LINUX_SERVER_FIRST.md)).

**English** | [Deutsch](../../de/security/CONTAINER_INTEGRITY_AUDIT.md)

**Status:** 2026-11-27, source `main` after #353. **Kind:** audit (code reading) and comparison with
existing tests; no product change. **Result:** no exploitable finding; test gaps G1–G7 are closed in a
second PR, limits L1–L3 stay documented.

## Scope

All productive read paths for `.pqkf`: `decrypt` (file, directory, stream), `decrypt --original-name`
(`files::decrypt_original`), `check`, `list` and `inspect` – across all formats: v1, v2 (several slots,
factor file), v3 (visible sender signature), v4 (stream, padding `PAD`, anonymous recipients `ANON` –
experimental, hidden sender `HIDDEN_SENDER`). Not covered: file races when opening and publishing
(#338), resource limits and fuzzing (#153), secret lifetime in memory (#147).

## Building blocks and evidence

| Property | Implementation (code) | Evidence (tests, matrix) |
|---|---|---|
| Fresh file key per file | `aead::generate_key()` per call in `files/encrypt.rs` (`write_archive`, also per source with `--each`) and `files/stream_v4.rs` | `crypto_stream::same_input_gives_different_ciphertext_with_new_key` (STREAM level only) → **G4** |
| Unique nonce | `crypto/stream.rs`: 7-byte random prefix per file ‖ counter u32 (big endian) ‖ "last chunk" flag; the counter advances only via `checked_add` | `crypto_stream::wrong_key_prefix_or_aad`; limit by code only → **G7** |
| Counter limit | After chunk 2^32 − 1 `advance` aborts with `Error::Crypto` (when encrypting and decrypting), never a repetition; upper limit ≈ 256 TiB | code reading only (**G7**) |
| Wraps of the slots | v1/v2: per slot a random 96-bit nonce under a single-use KEK (salt or KEM ciphertext per file); v4 has its own domain `PQKeep/file/v4\0`; anonymous slots use their own HKDF info | `files_v2_tamper::c04_*`, `files_anonymous`, QA1-FMT-004/-013 |
| Header as AAD | Stream AAD = SHA3-256 of the **re-encoded** header (`FileHeader::stream_aad`, `HeaderV2::stream_aad`); the parser therefore has to be canonical | v2: fuzzer `pqkf_header_v2` requires `encode == bytes read`; v1: fuzzer `pqkf_header` only checks re-encoding → **G1**; byte flips v1/v2 in `files_tamper_keys`, `files_v2_tamper` (partly samples, QA1-FMT-003) → **G2** |
| Key commitment | v3 `commit` in the sender block, v4 `commit` in every header, checked before the stream (`check_commit`, `check_commit_v4`) | `files_signed`, `files_stream_v4`, QA1-FMT-010/-011 |
| End of data | STREAM: last chunk with flag 1, the reader detects it by reading ahead (`stream_io::refill`), a file with an exact multiple of the chunk length ends with an empty last chunk; archive: end entry with entry count, nothing after it (`DecryptReader::finish`); v4: trailer `U64 ‖ U64 ‖ PQKFEND\0`, padding only zero bytes, canonical length, optionally the sender block | `crypto_stream::{truncated_and_appended, exact_multiple_cannot_be_cut_at_boundary, swapped_and_removed_chunks}`, `tail_v4_tests`, QA1-REC-001 |
| Checksum per file in the archive | SHA3-256 per entry (`ArchiveReader::copy_file`), in addition to the AEAD | QA1-REC-001 |
| Publication only after complete verification | file: `write_file` → archive end, `finish`, signature (`verify`) → `TempOutput::publish`; directory: `fill_dir` → `finish` → `verify` → `publish`; stream: `copy_payload` (trailer, optionally hidden sender) → truncate → `verify` → `publish`; original name: same functions, then `publish_child` | QA1-REC-007/-008/-012, `files_output`, `files_original` |
| No output on error | `TempOutput` on `Drop` removes only its own temporary output (`.name.tmp-…`, Linux 0600); the target never appears | QA1-REC-008/-009/-010 |
| `check`/`list` | `scan::read` reads completely like `decrypt` (archive end, trailer, signature); `list` returns entries only on success | `files_check`, `files_list`, QA1-REC-004 |
| Signature v3 / hidden sender | v3: hash over header ‖ ciphertext, signature at the end of the file, verified before publishing; v4 hidden: hash over the plaintext in locked memory, verified in the trailer before publishing | `files_signed`, `files_hidden_sender`, QA1-FMT-010/-014 |

## Matrix: format × path

✔ = protection in code and test present; ◐ = protection in code, test incomplete (gap in brackets);
— = this path does not exist for this format.

| Format | decrypt file/directory | decrypt stream | --original-name | check | list |
|---|---|---|---|---|---|
| v1 | ✔ (G1) | — | ✔ | ✔ | ✔ |
| v2 | ✔ | — | ✔ | ✔ | ✔ |
| v3 | ◐ (G2, G3) | — | ◐ (G2) | ✔ | ◐ (G2) |
| v4 file/directory (PAD/ANON/HIDDEN) | ◐ (G2, G3, G5) | — | ◐ (G2) | ✔ | ◐ (G2) |
| v4 stream (also PAD/HIDDEN) | — | ◐ (G3, G5) | rejected ✔ | ✔ | bytes only ✔ |

All paths: abort by kill (G6), freshness (G4), counter limit (G7).

## Gaps and status

Status after PR 2 (#335): **G1–G6 closed, no finding** – all variants are rejected, never any output.
Evidence: `fuzz/fuzz_targets/pqkf_header.rs` (G1, requires `encode == bytes read`; 5.8 million local
runs with real v1 headers as seeds), `tests/integrity_headers.rs` (G2, every header byte of all eight
format variants with `decrypt`, in turn `check`/`list`/`--original-name`), `tests/integrity_chunks.rs`
(G3, G4), `src/files/recovery_v4_tests.rs` (G5), `tests/integrity_kill.rs` (G6, Linux). Open: **G7**
(after #147). Attack matrix 1.7.0: QA1-FMT-003 covered, QA1-REC-003 partial (limit L1), new
QA1-FMT-015.

- **G1** The v1 header fuzzer only checks that re-encoding is stable, not `encode == bytes read` as for
  v2. Since the AAD derives from the re-encoded header, v1 should be shown strictly canonical as well
  (fuzz target and test).
- **G2** Flipping every header byte is shown for v1 (`check`), partly samples for v2, and not completely
  for v3/v4 – and not for all paths (`decrypt`, `check`, `list`, `--original-name`).
- **G3** Swapping, duplicating, removing chunks and cutting at every chunk boundary is tested only at
  the STREAM level; at file level archive and stream with padding or hidden sender, cutting **inside**
  the trailer and a chunk from a second file are missing.
- **G4** Freshness only at the STREAM level: encrypting the same source twice should give a different
  prefix, a different key commitment and a different ciphertext at file level as well (v1–v4).
- **G5** Fault plans when decrypting (QA1-REC-008) cover v1/v2; v4 stream and v4 archive with padding or
  hidden sender are missing.
- **G6** Kill during `decrypt` (QA1-REC-003): the target must never appear; a temporary leftover must be
  detected on the next run (Linux).
- **G7** The counter limit is shown by code reading only; a test would need a test hook in `src/crypto` –
  only after #147 so as not to disturb its rework.

## Note (no finding)

- `fill_dir` sums `report.bytes` without `checked_add`, `scan::directory` with it. An overflow would need
  2^64 bytes actually read and is therefore unreachable; aligning is optional (own approval, production
  code).

## Limits (remain)

- **L1** After kill, crash or power loss **temporary plaintext** (hidden name, Linux 0600) may remain;
  there is no secure deletion. It is never published under the target name. **Status #338:** file and
  stream targets are unnamed on Linux (`O_TMPFILE`) – no named leftover after a kill
  (`tests/integrity_kill.rs`); directory targets, Windows, file systems without `O_TMPFILE` and physical
  remnants after power loss remain open. Since #366 the command line reports leftovers of earlier runs
  next to the target and removes them on request.
- **L2** Publication of directories and the path without hard links (for example FAT) are "check and
  rename", not atomic → #338.
- **L3** Older, already released program versions are not executed (QA1-FMT-008); by code they report new
  formats as "unsupported".
