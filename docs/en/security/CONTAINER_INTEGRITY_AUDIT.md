# Container integrity (#335)

**English** | [Deutsch](../../de/security/CONTAINER_INTEGRITY_AUDIT.md)

**Status:** 2026-11-27, source `main` after #353. **Kind:** audit (code reading) and comparison
with existing tests; no product change. **Result:** no exploitable finding; test gaps G1–G7 are
closed in a second PR, limits L1–L3 stay documented.

**Scope:** all productive read paths for `.pqkf` – `decrypt` (file, directory, stream), `decrypt
--original-name`, `check`, `list`, `inspect` – across v1, v2 (several slots, factor file), v3
(visible sender signature) and v4 (stream, padding `PAD`, anonymous recipients `ANON` –
experimental, hidden sender `HIDDEN_SENDER`). Not covered: file races when opening and
publishing (#338), resource limits and fuzzing (#153), secret lifetime in memory (#147).

**Building blocks:** fresh file key per file (`aead::generate_key()` per call, also per source
with `--each`); nonce = 7-byte random prefix per file ‖ u32 counter (big endian) ‖ last flag, the
counter only advances via `checked_add` and aborts after chunk 2^32 − 1 (≈ 256 TiB) instead of
repeating; slot wraps use random 96-bit nonces under single-use KEKs (per-file salt or KEM
ciphertext), v4 with its own domain; the stream AAD is SHA3-256 of the **re-encoded** header, so
the parser must be canonical (v2 fuzzer requires `encode == bytes read`, v1 fuzzer only checks
stable re-encoding → G1); key commitment (v3 sender block, every v4 header) is checked before the
stream; end detection via the last flag (read-ahead; an exact chunk multiple ends with an empty
last chunk), the archive end entry with entry count and nothing after it, and for v4 the trailer
(zero-only canonical padding, optional sender block); per-entry SHA3-256 in archives; publication
only after complete verification (archive end, `finish`, signature) via `TempOutput`, which on
`Drop` removes only its own temporary output (`.name.tmp-…`, Linux 0600) – the target never
appears; `check`/`list` read completely like `decrypt`, `list` returns entries only on success;
v3 signature over header ‖ ciphertext, hidden sender over the plaintext hash, both verified before
publishing. Evidence: tests and attack cases listed in the German table above.

**Matrix:** v1 and v2 are covered on all paths (v1 header canonicality G1); v3, v4 files/
directories and v4 streams are protected in code, with test gaps G2 (every header byte on all
paths), G3 (file-level chunk swap/duplicate/remove, cuts at every boundary and inside the trailer,
a chunk from a second file) and G5 (fault plans for v4); all paths: kill during decrypt (G6),
freshness at file level (G4), counter limit (G7, code reading only – a test needs a test hook in
`src/crypto`, deferred until after #147).

**Status after PR 2 (#335): G1–G6 closed, no finding** – every variant is rejected, never any
output (evidence: `fuzz/fuzz_targets/pqkf_header.rs`, `tests/integrity_headers.rs`,
`tests/integrity_chunks.rs`, `src/files/recovery_v4_tests.rs`, `tests/integrity_kill.rs`); open: G7
(after #147). Attack matrix 1.7.0: QA1-FMT-003 covered, QA1-REC-003 partial (limit L1), new
QA1-FMT-015.

**Note (no finding):** `fill_dir` sums `report.bytes` without `checked_add` (`scan::directory`
uses it); an overflow needs 2^64 bytes actually read and is unreachable; aligning is optional and
needs its own approval.

**Limits:** L1 after kill, crash or power loss **temporary plaintext** (hidden name, Linux 0600)
may remain – no secure deletion, never published under the target name (status #338: file and
stream targets are unnamed on Linux via `O_TMPFILE`, no named leftover after a kill; directories,
Windows, file systems without `O_TMPFILE` and physical remnants after power loss remain); L2 directory
publication and the path without hard links (e.g. FAT) are check-and-rename, not atomic → #338;
L3 already released old versions are not executed (QA1-FMT-008); by code they report new formats
as "unsupported".
