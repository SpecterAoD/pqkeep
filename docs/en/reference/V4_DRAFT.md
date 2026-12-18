# Format v4: privacy and stream mode

> **Note (0.2.0):** PQKeep supports Linux only. Windows and desktop parts described here (context menu, dialogs, menu, `pqkeepw`) are frozen until after 1.0 and kept in the branch `archive/windows-desktop` ([ADR Linux server first](../development/ADR_LINUX_SERVER_FIRST.md)).

**English** | [Deutsch](../../de/reference/V4_DRAFT.md)

> Format for #316 (padding, anonymous recipients, hidden sender) **together with #83** (stream mode:
> encrypting from stdin), SPEC v2.21, section 9 U5 and S2. Both change content or header, hence **one**
> version scheme. Implemented in separate PRs (see [Implementation](#implementation) and the status
> notes). For file/directory encryption without padding, recipient anonymity or a hidden sender,
> v1/v2/v3 remain byte for byte unchanged (D3). Streams always use v4. Random outer names
> (#315) need no new format and are already implemented ([FILE_FORMAT.md](FILE_FORMAT.md)).

## Goals

- **Padding** (`--pad`): reduce leakage of the exact content length.
- **Anonymous recipients** (`--anonymous-recipients`): no recipient IDs in the clear; files can no longer
  be attributed to each other or to persons through key IDs.
- **Hidden sender** (`--hide-sender`, only with `--sign-with`): sender key and signature only in the
  encrypted part; only someone who can open the file can verify it.
- **Stream** (`encrypt --stdin`, `--stdout`; #83): encrypt data of unknown length from a pipe, constant
  memory, no temporary files with `--stdout`. Decryption goes only into a file (S2b dropped, maintainer
  2026-11-08).
- Level `--privacy high` = random name (#315) + padding + anonymous recipients + hidden sender (where
  applicable); menu and context menu offer only the level; presets later via profile/setup (#136,
  #48–#50).
  If any recipient does not use ML-KEM-1024, the preset emits a notice, leaves all recipient IDs
  visible and retains the other applicable privacy settings. Explicit `--anonymous-recipients`
  rejects that set. Anonymity is experimental (#340); opt out with `--no-anonymous-recipients`.

## Decisions (P1–P9)

Proposals; approved by merging this draft (instruction by Thomas 2026-11-25: #315 and #316 "in one go up
to the merge"). The explicitly requested **D1 exception** is P4.

| No. | Question | Decision (proposal) | Rejected alternative |
|---|---|---|---|
| P1 | Version scheme | **one** new version **4** with **option bits** in the header; v4 only if an option requires it (D3). Unknown bits → "not supported" | one version per option (v4, v5, …): combinations explode, #83 and #316 would need separate readers |
| P2 | Stream content (#83) | new content type **3 "stream"** (raw bytes, no archive), v4 only | stream as an archive with one file of unknown size: an archive entry needs the size in advance |
| P3 | Where do length, padding and hidden sender live? | in a **closing block (trailer) at the end of the encrypted stream**, fixed length depending on the option bits; the reader holds back only that many bytes (constant memory) | length in the header: unknown for stdin; a second pass/seeking back is impossible with `--stdout` |
| P4 | **D1 exception** | **anonymous recipients only on request** (`--anonymous-recipients` or the high level); **D1 (visible IDs) stays the default** | always hidden (up to 64 trial decapsulations for every file, worse error message) |
| P5 | Anonymous slots: Kyber level | **ML-KEM-1024 only** (same ciphertext length for everyone; the level reveals nothing) | all levels: the length 768/1088/1568 reveals the level and narrows down recipients |
| P6 | Order of anonymous slots | **ascending by KEM ciphertext** (canonical, yet random – reveals nothing) | ascending by ID (no longer exists) or arbitrary (not canonical) |
| P7 | Padding scheme | **PADMÉ** (Nikitin et al. 2019) over the length of the whole plaintext; at most ~12 % extra, usually < 3 %; leaks only O(log log L) bits | fixed blocks (leak more for large files) or random length (averages out over many files) |
| P8 | Key commitment | `commit` (as v3, S4) **in every v4 file** – 32 bytes, protects multi-recipient files even without a signature against "different plaintexts per recipient" | only with a signature |
| P9 | What does the hidden sender sign? | header, **plaintext including padding and the boundary between them** (`SHA3-512(H) ‖ SHA3-512(N) ‖ U64(payload length) ‖ U64(padding length)`, domain "hidden"); without the lengths a recipient with a re-encrypted trailer could pass padding zero bytes off as signed content (Codex finding #324). Together with `commit` the ciphertext is thereby uniquely determined | the ciphertext (as v3): impossible because the signature itself sits inside the ciphertext |

## `.pqkf` v4 layout

```text
M  = "PQKFENC\0" ‖ U16(4) ‖ U8(content 1/2/3) ‖ U32(65536) ‖ nonce_prefix[7] ‖ U16(options)
     ‖ U8(n) ‖ slot_1..n ‖ [sender block, SIGNED only] ‖ commit[32]
H  = M ‖ wrap_1..n (48 bytes each)
File = H ‖ C ‖ [Σ, SIGNED only]
C  = STREAM as v1–v3 (chunks of 64 KiB + tag, end marker in the last chunk), stream AAD = SHA3-256(H)
Plaintext of C:  N ‖ T     with  N = payload ‖ padding
```

**Option bits** (U16, little endian; all other bits must be 0, otherwise "not supported"):

| Bit | Name | Meaning |
|---|---|---|
| 0x0001 | PAD | padding after the payload (PADMÉ) |
| 0x0002 | ANON | all recipient slots are anonymous (type 5) |
| 0x0004 | SIGNED | visible sender as v3 (sender block in M, Σ at the end of the file) |
| 0x0008 | HIDDEN_SENDER | sender and signature in the trailer T; excludes SIGNED |

Content type 3 ("stream") is allowed only in v4; a v4 without an option bit and with content 1/2 is
invalid (v1/v2/v3 must be written then – D3 stays canonical).

**Slots:** passphrase (type 1) and recipient with ID (type 2) as v2. New:

```text
anonymous recipient slot = U8(5) ‖ U8(kem = 3) ‖ KEM ciphertext[1568] ‖ nonce[12]
Wanon = HKDF-SHA3-256(salt = ct, IKM = ss, info = D ‖ "wrap/anonymous\0", 32)   with D = "PQKeep/file/v4\0"
WrapAAD(i) = D ‖ "aad/wrap\0" ‖ L(M) ‖ U8(i)           (as v2, v4 domain)
commit     = SHA3-256(D ‖ "commit\0" ‖ file key)
```

Rules: 1–65 slots, passphrase at most once and first; with ANON **only** type 5 as recipients (no mixing
with type 2, otherwise the anonymity would be half-hearted), strictly ascending by ciphertext; without
ANON no type 5. Header ≤ 256 KiB.

**Trailer T** (at the end of the plaintext, length known from the option bits):

```text
T = [hidden_sender, HIDDEN_SENDER only] ‖ U64(payload length) ‖ U64(padding length) ‖ "PQKFEND\0"
hidden_sender = U8(algorithm = 1) ‖ public_key[2592] ‖ Σh[4627]
message_h = D ‖ "sig/hidden\0" ‖ SHA3-512(H) ‖ SHA3-512(N) ‖ U64(payload length) ‖ U64(padding length)
Σh = ML-DSA-87.Sign(sk, message_h, context "PQKeep/pqkf-sig/v1")
Padding: only zero bytes; padding length = PADMÉ(|N without padding| + |T|) − (|N without padding| + |T|), 0 without PAD
```

The reader checks: trailer complete before the STREAM end marker, marker `PQKFEND\0`, lengths add up
exactly to the plaintext length, padding only zero bytes, with PAD exactly the PADMÉ length (canonical),
without PAD padding 0. For content 1/2 the archive must end exactly before the padding.

PADMÉ(L): `E = ⌊log2 L⌋, S = ⌊log2 E⌋ + 1, z = E − S, L' = (L + 2^z − 1) & ~(2^z − 1)`. Examples:
1000 → 1024 (+2.4 %), 1,000,000 → 1,015,808 (+1.6 %), 10,000,000 → 10,223,616 (+2.2 %),
1,000,000,000 → 1,006,632,960 (+0.7 %).

## Flows

**Encrypting:** options → v4 only if needed → file key, `commit`, write the header → stream the payload
(for stdin until EOF, U64 counter; with HIDDEN_SENDER compute SHA3-512 over N at the same time) → padding
→ trailer → last chunk with end marker → with SIGNED append Σ. With `--stdout` the output is written
directly (no publishing, no temporary file); an interruption leaves an incomplete file that safely fails
on decryption (end marker missing). SIGPIPE: clean error, no partial success.

**Decrypting / `check`:** header → slots: with ID as before (D1 message "not for you" before the
decapsulation); with ANON try every type-5 slot (at most 64 decapsulations + GCM; ML-KEM with implicit
rejection yields only randomness for a wrong key) – only afterwards the message "no slot for this key" →
check `commit` → decrypt the stream, holding back the last |T| bytes → check the trailer → if present check
Σh or Σ → only then publish. Content 3 is decrypted **only into a file** (temporary file, truncated to the
payload length at the end, then published); never to stdout.

**`inspect`:** shows version, options, content type, slots (anonymous ones without ID), for SIGNED the
**unverified** sender, for HIDDEN_SENDER only "signed (hidden)". No length (it exists only encrypted).

## Compatibility and errors

| Case | Result |
|---|---|
| none of the new options | v1/v2/v3 unchanged, byte for byte |
| v4 file with 0.1.0-beta.1 up to today | "not supported" (unknown version), never silently |
| unknown option bit, SIGNED + HIDDEN_SENDER, type 5 without ANON, type 2 with ANON, kem ≠ 3 for type 5 | "not supported" or invalid, before any derivation |
| option bit removed/set, content type changed (downgrade) | M changes → WrapAAD and stream AAD do not match → "decryption failed" |
| stream truncated (also exactly at a chunk boundary) | end marker missing → "decryption failed", no output |
| data appended, chunks swapped | "decryption failed" |
| trailer broken, lengths do not match, padding ≠ 0, padding not PADMÉ | invalid, no output |
| hidden signature invalid / other sender with `--signer` | error (exit 7), no output |
| no anonymous slot matches | "no slot for this key" after all attempts |
| `decrypt` of a stream without a target or to stdout | usage error; only into a file |

## Threat model (addendum)

- **Padding** reduces length leakage; it does not conceal the order of magnitude, and some lengths
  need no extra padding. The number of files, header size (number
  of slots) and timestamps stay visible. Encrypting the same content several times yields the same padded
  length.
- **Anonymous recipients:** hides *for whom* a file is; the **number** of slots stays visible (decoy slots
  would be a later extension). The anonymity relies on the ANO-CCA property of ML-KEM (FO transform with
  implicit rejection; literature among others Grubbs, Maram, Paterson 2022 and Xagawa 2022) – to be
  re-checked before implementation and documented in CRYPTO.md. The trial decapsulation costs up to 64
  ML-KEM-1024 operations when opening (milliseconds); timing differences reveal only to the opener which
  slot matched.
- **Hidden sender:** outsiders do not see who the file comes from; recipients see and verify it. Mainly
  useful with anonymous recipients. A recipient can still re-encrypt under their own name (as v3).
- **Stream:** truncation is always detected (STREAM end marker); there is no partial output when
  decrypting (file only, publish after verification). With `--stdout` when encrypting, the recipient of the
  pipe is responsible for interruptions; the file then stays unreadable instead of silently incomplete.

## Test catalogue (excerpt, status "planned")

| ID | Case |
|---|---|
| P01 | v1/v2/v3 without an option unchanged byte for byte (KAT comparison) |
| P02 | every combination of option bits and content types: round trip (file, directory, stream 0 bytes, 1 byte, chunk boundary ± 1, > 4 GiB via counter test) |
| P03 | downgrade: flip every option bit, version 4 → 3/2/1, change content type → error, no output |
| P04 | truncation at every chunk boundary and inside the trailer, appending, swapping |
| P05 | trailer: wrong marker, lengths ± 1, padding ≠ 0, non-PADMÉ length, archive ends before/after the padding |
| P06 | PADMÉ reference values (independent Python script) and maximum overhead |
| P07 | anonymous: right key at every position 1–64; wrong key → message only after all; mixing type 2/5 rejected; kem ≠ 3 rejected; non-canonical order rejected |
| P08 | hidden sender: flip the signature, other sender, `--signer`, header/plaintext change, **boundary payload/padding shifted (re-encrypted trailer)**, SIGNED + HIDDEN rejected |
| P09 | wrong `commit` with several recipients (different file keys per wrap) → error |
| P10 | `--stdin`/`--stdout`: large streams with constant memory, empty input, SIGPIPE, no temporary file |
| P11 | fuzz target `pqkf_header_v4` and trailer parser (#153); extend the attack catalogue QA1-FMT-* |

## Implementation status

**Step 1 (core) implemented** (`src/files/format_v4.rs`, `stream_v4.rs`; provisional API until #98:
`files::encrypt_stream`, `files::encrypt_stream_to`; decrypting via `decrypt`/`check`). Refinements
compared with the draft:
- Slots and key derivations (KEK) unchanged from v2; only WrapAAD uses the domain `PQKeep/file/v4\0`. `M`
  contains version and option bits and is therefore bound to every wrap and every chunk.
- With `SIGNED` the sender block is byte-identical to the v3 block (algorithm ‖ key ‖ `commit`), holding
  the v4 `commit` there; the signature message is that of v3 (H contains version 4).
- `PAD`, `ANON`, `HIDDEN_SENDER` and unknown bits: "not supported"; v4 only with content 3.
- The reader holds the 24 trailer bytes back in the locked buffer; for streams `list` shows no entries,
  only bytes; `decrypt` under original names is not possible for streams (no name).
- Tests: `tests/files_stream_v4.rs`, `src/files/{format_v4,stream_v4}_tests.rs`; attack matrix
  QA1-FMT-011; the header fuzzer `pqkf_header_v2` covers v4 as well.

**Step 2 (#83, command line) implemented:** `encrypt --stdin` with `--out` (atomic) or `--stdout` (no
temporary file, messages on stderr); passphrase only via `--passphrase-file` or recipients only, signature
with `--sign-passphrase-file`; `--json` (source `"-"`); sandbox without target directory for `--stdout`;
a broken pipe = exit 1. Decryption only into a file. Tests `tests/cli_stream.rs` (P10).

**Step 3 (padding, `PAD`) implemented:** `encrypt --pad` (also with `--stdin`); the level
`--privacy high` sets `--pad` and `--random-name`. With `PAD`, v4 is also written for files and
directories; plaintext = archive or payload ‖ zero bytes ‖ trailer, padding = PADMÉ(length + 24) −
(length + 24). The reader checks: zero bytes only, lengths add up, padding exactly canonical, the archive
ends exactly before the padding; for streams the temporary file is truncated to the payload length after
all checks. API: `files::EncryptOptions { pad }`, `encrypt_with_options`, `encrypt_many_with_options`
(provisional until #98). Tests: `tests/files_padding.rs`, `tests/cli_padding.rs`, unit tests; PADMÉ
reference `scripts/v4_padme_reference.py` (P06); QA1-FMT-012.

**Step 4 (anonymous recipients, `ANON`) implemented as EXPERIMENTAL** (decision by Thomas 2026-11-27,
research #340): `encrypt --anonymous-recipients` (only with `--to`, only ML-KEM-1024, a warning on every
use, not part of "privacy high", not in the menu/context menu). Slot type 5 as in the draft; wrapping key
HKDF(salt = ciphertext, IKM = secret, info = `PQKeep/file/v4\0wrap/anonymous\0`); rules: ANON ⇔ type 5, no
mixing with type 2, ascending by ciphertext. With ANON, v4 is written for every content type (always with
a trailer). Opening tries all anonymous slots; only afterwards "no slot for this key". Tests
`tests/files_anonymous.rs`, `tests/cli_anonymous.rs`, rule unit test; QA1-FMT-013 (partial, gap #340).

**Step 5 (hidden sender, `HIDDEN_SENDER`) implemented:** `encrypt --sign-with … --hide-sender` (without
`--sign-with` a usage error, exit 2); the level `--privacy high` hides the sender when signing. With
`HIDDEN_SENDER`, v4 is written for every content type; the header has no sender block, the trailer carries
`U8(1) ‖ key ‖ Σh` (7220 bytes) before the lengths; PADMÉ counts the whole trailer (7244 bytes). Writer and
reader hash the plaintext (payload ‖ padding) while streaming in locked memory; the reader holds back 7244
bytes, verifies Σh over header, hash and both lengths **before** publishing and only then compares with
`--signer` (the identity is not visible before). `inspect` shows "signed, sender hidden" (JSON
`signer: {hidden: true, verified: false}`). API: `EncryptOptions { hide_sender }` (provisional until
#98). Tests `tests/files_hidden_sender.rs`, `tests/cli_hidden_sender.rs`, a unit test with a re-encrypted
trailer (shifted boundary, flipped signature, unknown type); QA1-FMT-014.

**Step 6 (complete `--privacy high`) implemented** (decision by Thomas 2026-11-27): the level sets a random
name, padding, the hidden sender when signing and – differing from step 4 – also the **experimental
anonymous recipients** if all recipients use ML-KEM-1024 (otherwise a notice, IDs visible). Every use
warns; deselect with `--no-anonymous-recipients`, in the menu and context menu (terminal and windows,
single and multiple) via a question marked "experimental", default keep. CLI `src/cli/anonymous.rs`; tests
`tests/cli_privacy_high.rs`.

## Implementation

One plan and PR each, order **before #98** (versioned core API; there options as `EncryptOptions`, stream
via `Read`/`Write` in the core), then #99 → #71:

1. Core v4: header with option bits, `commit`, trailer without options (length), content type 3, reader for
   all v4 rules, fuzz target.
2. CLI stream (#83): `encrypt --stdin`, `--stdout`, sandbox without target directory, tests P10.
3. Padding (PAD) – core + `--pad`.
4. Anonymous recipients (ANON) – core + `--anonymous-recipients`, CRYPTO.md evidence.
5. Hidden sender (HIDDEN_SENDER) – core + `--hide-sender`.
6. Level `--privacy high` complete (menu and context menu already ask for the level since #315), docs,
   changelog.
