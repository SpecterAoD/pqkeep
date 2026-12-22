# Encrypted file format (`.pqkf`)

> **Note (0.2.0):** PQKeep supports Linux only. Windows and desktop parts described here (context menu, dialogs, menu, `pqkeepw`) are frozen until after 1.0 and kept in the branch `archive/windows-desktop` ([ADR Linux server first](../development/ADR_LINUX_SERVER_FIRST.md)).

**English** | [Deutsch](../../de/reference/FILE_FORMAT.md)

A `.pqkf` file always contains a small archive (single file = one entry, directory = all entries).
Not available via the REST API.

### Versions at a glance

| Version | Written when | New | Description |
|---|---|---|---|
| v1 | default (passphrase or one recipient) | base format: archive with STREAM AEAD | this document |
| v2 | `--factor-file`, several recipients (repeated `--to`), `--with-passphrase` | access slots, factor file (readable from beta.3) | [V2_DRAFT.md](V2_DRAFT.md) |
| v3 | `--sign-with` | sender signature in the container (from beta.4) | [V3_SIGNED.md](V3_SIGNED.md) |
| v4 | `--pad`, `--hide-sender`, `--anonymous-recipients` (experimental), `--stdin`, level `--privacy high` | padding, hidden sender, anonymous recipients, stream mode (from beta.6) | [V4_DRAFT.md](V4_DRAFT.md) |

Without these options PQKeep still writes v1; older program versions report newer formats as
"unsupported". Detached signatures (`.pqsig`): [SIGNATURE_FORMAT.md](SIGNATURE_FORMAT.md); key files:
[FORMAT.md](FORMAT.md).

**Layout:** plaintext header (magic `PQKFENC\0`, version 1, content type, mode, chunk size 65536,
7-byte nonce prefix, mode data — Argon2id parameters and salt, or ML-KEM set, recipient ID and KEM
ciphertext — wrap nonce and 48-byte wrapped file key), followed by a STREAM-encrypted archive
(dir / file with size and SHA3-256 / end with entry count). Little endian; UTF-8 paths with "/".

**Keys:** fresh random 256-bit file key and nonce prefix per encryption. Passphrase mode wraps it
with Argon2id; recipient mode with ML-KEM → HKDF-SHA3-256 (salt = KEM ciphertext, info = domain tag ‖
recipient ID). The wrapped key is bound to all preceding header fields; every stream chunk carries
SHA3-256 of the whole header as AAD. `inspect` shows mode and recipient ID without a key.

**Decryption safety:** plaintext only goes to our own temporary file/directory; publishing happens
after full verification (chunks, last flag, checksums, count, paths, nothing after the end); on any
error the temporary output is removed and the target never appears. Existing targets are never
overwritten. Strict path rules (no `..`, absolute paths, `\`, `:`, reserved Windows names, control
characters, trailing space/dot, length/depth/entry limits, case-insensitive duplicates, entries
below a file). No symlinks/devices are ever created; Linux modes 0600/0700. This strictness is
needed because in recipient mode anyone with the public key can craft a correctly encrypted file.

**Names differing only in case:** `decrypt --case-sensitive` (`files::decrypt_with_options`) accepts them
for archives of your own that older versions wrote from Linux directories (#397). True duplicates and
entries below a file stay an error, and a target that does not distinguish case (e.g. FAT) is refused
before anything is written, because it would merge directories silently. `check` and `list` have no
such option and keep refusing.

**Encryption:** recursive, sorted, symlinks never followed; symlinks, special files, non-UTF-8 and
non-portable names are skipped and reported; a file changing while being read aborts the operation;
output is written atomically. If two paths of the source differ only in case (`A.txt` and `a.txt`),
encryption aborts **before any output**: such an archive would be refused when decrypting (#397). Find
them with `find DIRECTORY | sort -f | uniq -Di` and rename them.

**Several sources:** one container (`encrypt a b folder -o selection.pqkf`, `files::encrypt_many`) uses
no new format – content "directory" whose top-level entries are the selected files and folders;
equal names (ignoring case) abort up front, a selected symlink is skipped; all or nothing. `--each`
writes one `.pqkf` per source with its own file key and, in passphrase mode, its own salt and
Argon2id derivation (about 1–2 s per file with "standard"); the passphrase is entered once and a
failing file does not stop the others. `decrypt` with several files uses the same passphrase or key
for all; mixed protection aborts up front. `--rename` picks a free name; at most 1000 sources.

**Random outer names (#315):** `encrypt --random-name` or `--privacy high` gives the `.pqkf` a
random name next to the source: 128 bits of OS randomness as 26 base32 characters (lower case,
`a–z2–7`) plus `.pqkf`. **No format change.** The original name lives encrypted in the archive: the
single entry of a file; a **directory** is encrypted with its name as the top-level entry; a
**container** puts everything below one top-level directory named after `--out` (without `.pqkf`),
while the file itself still gets a random name in the directory of `--out`; with `--each` every
source gets its own random name. Outside a container a random name and `--out` exclude each other.
`decrypt` restores the original name **next to the source** – automatically if the name has the random
shape and no `--out` is given, otherwise with `--original-name` (excludes `--out`). The usual path
rules apply; a file name must be a single portable name, a directory archive must have all entries
below **one** top-level directory (else "no single original name", nothing is created). Never
overwrites; `--rename` picks a free name; temporary output is named after the source. `inspect` shows
no names; `list` shows archive names only after unlocking. Size and the number of `.pqkf` files stay
visible (padding follows in the format draft #316). Menu and context menu (terminal and windows,
single and several files) ask for the level "privacy high" when encrypting; the context menu
decrypts randomly named files under their original name.

**Data stream (format v4, #83):** content type 3 "stream" holds arbitrary data of unknown length
(e.g. from a pipe) without an archive, format v4 only ([V4_DRAFT.md](V4_DRAFT.md)): v2 header with version
4, option bits and key commitment; the plaintext ends with a trailer (payload length, padding,
`PQKFEND\0`) that is checked and never output. Truncation – also exactly at a chunk boundary – is always
detected; decryption goes into a file only; older versions report "unsupported". Command line:
`encrypt --stdin --out …` or `--stdout` ([SERVER.md](../user/SERVER.md)).

**Padding (format v4, #316):** `encrypt --pad` (also part of `--privacy high`) hides the exact size: zero
bytes follow the data up to the next PADMÉ step (at most ~12 %, usually < 3 % more), e.g. 1001 and 1050 bytes
give equally large files. This writes format v4 (readable from beta.6), also for files and directories; the
padding is authenticated, checked when decrypting (zero bytes only, exact length) and never output. The
order of magnitude, number and timing of files stay visible.

**Anonymous recipients (experimental, #316/#340):** `encrypt --anonymous-recipients --to …` writes slots
**without recipient ID** (ML-KEM-1024 only, format v4, readable from beta.6); outsiders cannot see for whom the
file is, only how many recipients there are; PQKeep tries all slots to open it. **Experimental**: anonymity is
not yet formally established for FIPS 203 (see [CRYPTO.md](CRYPTO.md), #340); PQKeep warns on every use. The level
`--privacy high` includes them when all recipients use ML-KEM-1024; deselect with `--no-anonymous-recipients`
or via the question in menu and context menu.

**Hidden sender (#316):** `encrypt --sign-with KEY --hide-sender` (also part of `--privacy high` when signing)
puts sender key and signature into the encrypted part (format v4, readable from beta.6). Outsiders only see
"signed, sender hidden"; whoever can decrypt verifies the sender (also against `--signer`) – only after
decrypting, but before any output. The file grows by about 7 KB.

**Limitations:** approximate total size is visible; timestamps/ownership/permissions are not kept;
originals are not deleted; a local attacker with write access to the source directory could swap a
file for a symlink or replace it between walk and open – PQKeep then aborts ("source changed") and writes nothing (#338, [file races](../security/FILE_IO_RACES.md)); such an attacker can of course still change a file's content; every output is written via handles and published without replacing
(GHSA-9vh5-2vch-2r68; Linux since beta.6, Windows since beta.7); with older Windows versions decrypt into trusted target directories only; memory use
is constant; if PQKeep is killed while decrypting (kill, crash, power loss) nothing unverified ever appears under the
target name; on Linux file and stream targets are **unnamed** (`O_TMPFILE`), so no named leftover remains
after a kill; for directories, on Windows and on file systems without `O_TMPFILE` a **temporary plaintext
file** with a hidden name (`.name.tmp-…`, Linux 0600) may remain; against leftovers on the medium (e.g.
after power loss) only **full-disk encryption** (LUKS, BitLocker) helps ([audit](../security/CONTAINER_INTEGRITY_AUDIT.md)).

## Archive listing (#117)

Listing reuses the existing parsers of all formats (v1–v4) and full checks without extraction. Listing-only caps
(10,000 entries/16MiB path bytes) do not change formats or check/decrypt limits. Verified metadata
is buffered within caps; constant payload buffers do not imply constant total RAM for path lists.
See / siehe [LIST.md](../user/LIST.md).
