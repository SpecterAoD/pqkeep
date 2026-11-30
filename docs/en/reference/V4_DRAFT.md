# Format v4: privacy and stream mode

**English** | [Deutsch](../../de/reference/V4_DRAFT.md)

> Format for #316 (padding, anonymous recipients, hidden sender) **together with #83** (stream mode:
> encrypting from stdin), SPEC v2.21, section 9 U5 and S2. Both change content or header, hence **one**
> version scheme. Implemented in separate PRs (see the status notes below). Everything is **optional and off
> by default**: without an option v1/v2/v3 stay **byte for byte** (D3). Random outer names (#315) need
> no new format and are implemented already.

**Goals:** padding (`--pad`) hides the exact size; anonymous recipients (`--anonymous-recipients`)
remove recipient IDs from the plaintext header; hidden sender (`--hide-sender`, only with `--sign-with`)
moves sender key and signature into the encrypted part; stream (`encrypt --stdin`, `--stdout`, #83)
encrypts data of unknown length with constant memory, decrypting only into a file (S2b dropped). Level
`--privacy high` = random name + padding + anonymous recipients + hidden sender where applicable; menu
and context menu offer the level only.

**Decisions P1–P9** (proposals; approved by merging this draft, maintainer's instruction 2026-11-25):
P1 **one** new version **4** with **option bits**, written only when needed (D3), unknown bits →
"unsupported"; P2 new content type **3 "stream"** (raw bytes, no archive), v4 only; P3 lengths, padding
and hidden sender live in a **trailer at the end of the encrypted stream** with a length fixed by the
option bits (reader holds back only that many bytes); P4 **D1 exception: anonymous recipients only on
request, visible IDs (D1) stay the default**; P5 anonymous slots **ML-KEM-1024 only** (equal ciphertext
length); P6 anonymous slots sorted ascending by KEM ciphertext; P7 **PADMÉ** padding over the whole
plaintext length (at most ~12 %, usually < 3 %, leaks O(log log L) bits); P8 key commitment `commit` in
**every** v4 file; P9 the hidden sender signs `SHA3-512(H) ‖ SHA3-512(N) ‖ U64(payload length) ‖ U64(padding length)`
(header, plaintext including padding and the boundary between them – otherwise a recipient could
re-encrypt the trailer and pass padding zeros off as signed content, Codex finding on #324), which together with `commit` fixes the ciphertext.

**Layout:**

```text
M  = "PQKFENC\0" ‖ U16(4) ‖ U8(content 1/2/3) ‖ U32(65536) ‖ nonce_prefix[7] ‖ U16(options)
     ‖ U8(n) ‖ slot_1..n ‖ [sender block, SIGNED only] ‖ commit[32]
H  = M ‖ wrap_1..n (48 bytes each);  file = H ‖ C ‖ [Σ, SIGNED only]
C  = STREAM as v1–v3, stream AAD = SHA3-256(H);  plaintext of C = N ‖ T,  N = payload ‖ padding
options: 0x0001 PAD, 0x0002 ANON, 0x0004 SIGNED (visible, as v3), 0x0008 HIDDEN_SENDER (excludes SIGNED)
anonymous slot = U8(5) ‖ U8(kem = 3) ‖ KEM ciphertext[1568] ‖ nonce[12]
Wanon  = HKDF-SHA3-256(salt = ct, IKM = ss, info = D ‖ "wrap/anonymous\0", 32),  D = "PQKeep/file/v4\0"
commit = SHA3-256(D ‖ "commit\0" ‖ file key)
T = [hidden sender: U8(1) ‖ public key[2592] ‖ Σh[4627]] ‖ U64(payload length) ‖ U64(padding length) ‖ "PQKFEND\0"
Σh = ML-DSA-87.Sign(sk, D ‖ "sig/hidden\0" ‖ SHA3-512(H) ‖ SHA3-512(N) ‖ U64(payload len) ‖ U64(padding len), ctx "PQKeep/pqkf-sig/v1")
padding = zero bytes up to PADMÉ(|payload| + |T|);  PADMÉ(L): E = ⌊log2 L⌋, S = ⌊log2 E⌋ + 1, z = E − S, round up to 2^z
```

Rules: content 3 only in v4; v4 without option bits and with content 1/2 is invalid (D3 stays canonical);
with ANON only type-5 recipient slots (no mixing with type 2), strictly ascending by ciphertext; type 5
without ANON is invalid; the trailer must be complete before the STREAM end flag, lengths must add up
exactly, padding must be zero and exactly PADMÉ (canonical); an archive must end exactly before the
padding.

**Flows:** encrypt → v4 only if needed → header → stream payload (stdin until EOF) → padding → trailer →
last chunk → Σ if SIGNED; with `--stdout` written directly (no temporary file); an interrupted output
stays undecryptable (missing end flag); SIGPIPE is a clean error. Decrypt/`check`: slots with ID as
before (D1 message before decapsulation); with ANON try every type-5 slot (≤ 64 decapsulations; ML-KEM's
implicit rejection yields only randomness for a wrong key), "no slot for this key" only afterwards →
`commit` → stream, holding back |T| bytes → trailer → Σh/Σ → publish. Content 3 is decrypted **only into
a file** (temporary file truncated to the payload length, then published), never to stdout. `inspect`
shows version, options, content type, slots (anonymous ones without ID), an **unverified** visible
sender or just "signed (hidden)"; no length.

**Compatibility:** no new option → v1/v2/v3 unchanged; v4 with all released versions → "unsupported";
unknown bits, SIGNED + HIDDEN_SENDER, type 5 without ANON, type 2 with ANON, kem ≠ 3 → unsupported or
invalid before any derivation; flipping option bits/version/content type → "decryption failed"
(M feeds WrapAAD and stream AAD); truncation (also at a chunk boundary), appending, reordering → "decryption
failed"; broken trailer → invalid; invalid hidden signature or other sender with `--signer` → exit 7;
decrypting a stream without a target or to stdout → usage error.

**Threat model:** padding hides the exact size, not its order of magnitude, the number of files, header
size (number of slots) or timestamps. Anonymous recipients hide *for whom* a file is, not *how many*
slots it has; anonymity relies on ML-KEM's ANO-CCA property (FO transform with implicit rejection; e.g.
Grubbs, Maram, Paterson 2022; Xagawa 2022) – to be re-checked and documented in CRYPTO.md before
implementation. The hidden sender is invisible to outsiders and verifiable by recipients. Streams:
truncation is always detected, decryption never produces partial output.

**Test catalogue (planned):** P01 v1–v3 unchanged byte for byte; P02 round trips for every option and
content combination incl. empty and boundary streams; P03 downgrade attempts; P04 truncation at every
chunk boundary and inside the trailer, appending, reordering; P05 trailer tampering; P06 PADMÉ
reference values from an independent script; P07 anonymous slots at every position 1–64, wrong key,
mixing/level/order rejected; P08 hidden sender tampering incl. a shifted payload/padding boundary (re-encrypted trailer), `--signer`, SIGNED + HIDDEN rejected; P09 wrong
`commit` with several recipients; P10 `--stdin`/`--stdout` large streams, empty input, SIGPIPE, no
temporary file; P11 fuzz target `pqkf_header_v4` and trailer parser (#153), attack catalogue QA1-FMT-*.

**Status: step 1 (core) implemented** (`src/files/format_v4.rs`, `stream_v4.rs`; provisional API until
#98: `files::encrypt_stream`, `files::encrypt_stream_to`; decrypting via `decrypt`/`check`). Refinements:
slots and KEK derivations unchanged from v2, only WrapAAD uses the domain `PQKeep/file/v4\0` (M carries
version and option bits); with `SIGNED` the sender block is byte-identical to v3 and holds the v4 `commit`,
the signature message is v3's; `PAD`, `ANON`, `HIDDEN_SENDER` and unknown bits are "unsupported", v4 only
with content 3; the reader holds the 24 trailer bytes back in the locked buffer; `list` shows no entries
for streams; streams have no original name. Tests: `tests/files_stream_v4.rs`, unit tests, attack case
QA1-FMT-011; the header fuzzer `pqkf_header_v2` also covers v4. **Step 2 (#83, command line)
implemented:** `encrypt --stdin` with `--out` (atomic) or `--stdout` (no temporary file, messages on
stderr); passphrase only via `--passphrase-file` or recipients only, signature with
`--sign-passphrase-file`; `--json` (source `"-"`); no target directory in the sandbox with `--stdout`; a
broken pipe exits with 1; decryption into a file only. Tests `tests/cli_stream.rs` (P10). **Step 3
(padding, `PAD`) implemented:** `encrypt --pad` (also with `--stdin`); level `--privacy high` sets `--pad` and
`--random-name`. With `PAD`, v4 is also written for files and directories; plaintext = archive or payload ‖
zero bytes ‖ trailer, padding = PADMÉ(length + 24) − (length + 24). The reader checks zero bytes only, lengths
adding up, exactly canonical padding and an archive ending exactly before the padding; for streams the
temporary file is truncated to the payload length after all checks. API: `files::EncryptOptions { pad }`,
`encrypt_with_options`, `encrypt_many_with_options` (provisional until #98). Tests, PADMÉ reference
`scripts/v4_padme_reference.py` (P06), QA1-FMT-012. **Step 4 (anonymous recipients, `ANON`) implemented
as EXPERIMENTAL** (maintainer decision 2026-11-27, research #340): `encrypt --anonymous-recipients` (with
`--to` only, ML-KEM-1024 only, warning on every use, not part of "privacy high", not in menu/context menu);
slot type 5 as drafted, wrapping key HKDF(salt = ciphertext, IKM = secret, info =
`PQKeep/file/v4\0wrap/anonymous\0`); rules ANON ⇔ type 5, no mixing with type 2, ascending by ciphertext; v4
for every content type (always with a trailer); opening tries all anonymous slots and reports "no slot for
this key" only afterwards. Tests and QA1-FMT-013 (partial, gap #340). **Step 5 (hidden sender,
`HIDDEN_SENDER`) implemented:** `encrypt --sign-with … --hide-sender` (usage error, exit 2, without
`--sign-with`); level `--privacy high` hides the sender when signing. With `HIDDEN_SENDER`, v4 is written
for every content type; the header has no sender block, the trailer carries `U8(1) ‖ key ‖ Σh` (7220 bytes)
before the lengths; PADMÉ counts the whole trailer (7244 bytes). Writer and reader hash the plaintext (payload ‖ padding) while streaming in locked
memory; the reader holds back 7244 bytes, verifies Σh over header, hash and both lengths **before**
publishing and only then compares with `--signer` (the identity is not visible earlier). `inspect` shows
"signed, sender hidden" (JSON `signer: {hidden: true, verified: false}`). API: `EncryptOptions {
hide_sender }` (provisional until #98). Tests incl. a unit test with a re-encrypted trailer (shifted
boundary, flipped signature, unknown type); QA1-FMT-014. **Step 6 (complete `--privacy high`) implemented** (maintainer decision
2026-11-27): the level sets random name, padding, the hidden sender when signing and – unlike step 4 – also the
**experimental anonymous recipients** when all recipients use ML-KEM-1024 (else a notice, IDs visible). Every
use warns; deselect with `--no-anonymous-recipients`, in menu and context menu (terminal and windows, single and
several) via a question marked "experimental", default keep. CLI `src/cli/anonymous.rs`; tests
`tests/cli_privacy_high.rs`.

**Implementation** (one plan and PR each, **before #98**, then #99 → #71): 1. core v4 (option bits,
`commit`, plain trailer, content type 3, reader, fuzz target); 2. CLI stream (#83); 3. padding; 4.
anonymous recipients (with CRYPTO.md evidence); 5. hidden sender; 6. full `--privacy high` (menu and
context menu already ask for the level since #315), docs, changelog.
