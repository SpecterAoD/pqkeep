# Key files and passphrases

How to look after a key file, change its passphrase and read the output of PQKeep in scripts. The file
format is described in [KEY_CONTAINER.md](KEY_CONTAINER.md).

## Looking after keys

**Backup:** you need both the key file (`*.key.json`) and the passphrase – there is **no recovery** and no
backdoor. Keep the key file in at least two separate places, for example an encrypted USB stick somewhere
else. The private key in it is encrypted with AES-256-GCM, but its **metadata** is plaintext. Store the
passphrase apart from the file (password manager, or paper in a safe place). Public data is not secret and can
be created again with `pqkeep age recipient` or `pqkeep pgp export`. Files encrypted for a key can **only** be
opened with the matching key file.

**Rotation:** key files carry a creation date but no expiry; an exported OpenPGP certificate expires after two years at
the latest ([PGP.md](PGP.md#expiry-of-your-own-certificate)). Replace encryption keys roughly every
1–2 years, signing keys every 1–3 years (NIST SP 800-57), or immediately when you suspect a compromise. An OpenPGP key
does both, so the shorter time applies:

1. Create a new key and share the new recipient or certificate; hand it over as under "Checking identity".
2. Decrypt existing data with the old key and encrypt it for the new one.
3. Retire the old key last. Revoke an OpenPGP key and send out the revocation
   ([PGP.md](PGP.md#revoking-your-own-key)); age has no revocation, so tell the senders.

Do not wait with the revocation if the key is compromised: revoke it first, as `compromised`. Create that revocation in
advance and keep it apart from the key file; if the key or its passphrase is lost, it can no longer be made.

Rotation only protects future data: a compromised key affects every file encrypted for it, including old copies.

**Deletion:** secure deletion is **unreliable** on SSDs and modern file systems. The protective principle is
encryption instead of deletion; PQKeep deliberately does not delete originals.

**Checking identity:** get the age recipient or certificate itself over a way you already trust, for example in person
on a USB stick or in a message signed with a key you have checked. If it came another way, let a program compare it
with a trusted copy (`cmp`, or `diff` for the fingerprints). Comparing by eye or by phone is the last resort: people miss
small differences, so compare every character, not only the beginning and the end.
A name in a key file proves nothing. In names and paths PQKeep prints control characters and characters that are
invisible or change the writing direction as `\u{…}`; it does not detect look-alike letters.

## Rekey

`pqkeep rekey` changes the passphrase of a private key file. Key material, key ID, public key, creation time,
metadata and format stay the same, so files encrypted for the key and its signatures stay valid. It does not
rotate or revoke the key; for OpenPGP keys see [PGP.md](PGP.md#revoking-your-own-key).

**New file, original unchanged:**

```text
pqkeep rekey jane.key.json --out jane.new.key.json
```

Enter the old passphrase, then the new one twice; input is hidden. The new passphrase must satisfy the
[rules](#passphrase-rules), the old one is only authenticated. The output must not exist. Check the result by
decrypting a known file or signing test data before you change your backups: `inspect` does not check the
passphrase.

**Replace the file, with an exact backup:**

```text
pqkeep rekey jane.key.json --out jane.key.json --backup jane.previous.key.json --force
```

PQKeep asks first, then publishes the exact old encrypted bytes at the backup path **before** it replaces the
source. The backup path must be separate and absent. An unrelated existing output or an existing backup is
never overwritten, even with `--force`. A source with additional hard links cannot be replaced in place.
Source, output and backup directories must be trusted and have only one writer.

**In scripts:**

```text
pqkeep --batch rekey jane.key.json --out jane.new.key.json --passphrase-stdin
```

Send exactly three UTF-8 lines: old passphrase, new passphrase, new passphrase again. Each ends with LF (CRLF
works) and is at most 4 KiB; then close stdin. Missing or extra lines, invalid UTF-8 or a mismatch fail without
a result. Replacing in place also needs `--backup` and `--force --yes`. `--passphrase-file` is rejected: one
file would be ambiguous between the old and the new passphrase. Never put secrets in arguments, environment
variables or shell history.

**Library:** `KeyFile::rekey` rewraps in memory, `RekeyFile` with `RekeyOptions` reads a bounded regular file and
publishes safely. It checks the original bytes again before the commit, but it is **not** an atomic
compare-and-swap or a process lock. Salt and nonce are always fresh. Only the library accepts other Argon2id
costs, and no component may be reduced. Using the same strong passphrase again is allowed.

### After an interruption

| Failure point | What you find |
|---|---|
| Before the backup is published | the original; a killed process may leave a private encrypted temporary file |
| While or after the backup is published | the original; a complete backup may already exist |
| Before the source is replaced | the original and the complete backup; perhaps an encrypted temporary file |
| After the source is replaced | the complete new key file and the exact backup; an error may still be reported |

Do not judge success by a file name and do not adopt a leftover temporary file. Keep the current key and the
backup, and verify the file you intend to use against known data. To restore, copy a verified backup to a
**new, absent private path**, keep both existing copies and use its old passphrase. A retry needs a new backup
path. There is no automatic restore.

**Limits:** outputs and backups need a file system with hard links, otherwise `rekey` stops. New files are
private (0600). File contents are synchronised before publication, the parent directory only as far as possible:
there is **no guarantee against an OS crash or power loss**. Old copies keep their old passphrase; changing it
neither erases nor revokes them.

## Passphrase rules

Every passphrase is first normalised with **Unicode NFKC**, so input that looks the same yields the same bytes
on every system ("é" as one character or as "e" + accent, full-width "Ａ" → "A", ligature "ﬁ" → "fi"). Length
counts **Unicode characters after NFKC**, not bytes; a composed emoji counts several times.

A new passphrase is rejected with all reasons that apply:

| Rule | Reason code |
|---|---|
| at least 16, at most 1024 characters | `TooShort` / `TooLong` |
| no control characters | `ControlCharacter` |
| no repetition ≥ 4 ("aaaa", also "AaAa") | `Repetition` |
| no sequence ≥ 4 ("1234", "abcd", "dcba") | `Sequence` |
| no keyboard row ≥ 4 (QWERTZ/QWERTY, also reversed) | `KeyboardPattern` |
| common passwords/words do not make up ≥ ⅓ (also leetspeak "P@ssw0rt") | `Blocklisted` |
| estimated entropy ≥ 128 bits (up to 256 with `--min-bits`) | `LowEntropy` |

No mixture of letters, digits and special characters is demanded (NIST SP 800-63B): ten random words in lowercase,
separated by spaces, are fine. A long run of letters without separators counts like words, even if it is random; split
it into groups or let the generator choose. The blocklist is small and self-made; it does not replace a check against large password lists. The rules apply
only on creation: existing files stay readable even if the rules change.

**Why 128 bits?** Grover's algorithm halves the bits **at most** (128 → 64 computationally). In practice every
guess would have to run Argon2id with ≥ 64 MiB on the quantum computer, one after the other – unrealistic as far
as is known today. But the passphrase is the weakest link next to AES-256 and ML-KEM, and estimates for self-made
passphrases tend to be too high. 128 bits are about 20 random characters or 10 random words.

**Estimate:** attackers guess words and patterns, not single letters.

| Part | Value |
|---|---|
| single random character | log2(character pool), pool = sum of the classes present (26/26/10/33, non-ASCII 100) |
| run of letters | at most like words: a word from the lists ≈ 12.9 bits (+1 for capitals), an unknown word 18 bits per started 10 letters |
| digit | log2(10) ≈ 3.3 bits (years, PINs) |
| repeated special/separator character | 1 bit |
| detected patterns (repetition, sequence, keyboard, blocklist) | 0 bits |

The word lists in `crates/pqkeep-cli/data/wordlists/` hold about 38,500 words: EFF (English, CC BY 4.0 – approved
exception), BIP-39 (10 languages, MIT), dys2p (German, BSD-3) and Björn Albers (German, MIT). Examples:
"Hund-Katze-Maus-2024!" ≈ 70 bits → rejected, "Kaffee Tasse Wolke Garten Fenster Brot 7!" ≈ 105 bits.

**No echo after a signal:** if something ends PQKeep by a signal (e.g. `kill`) while it asks for a passphrase, the
terminal keeps hiding what you type. `stty sane` restores it. Ctrl-C at the prompt is not affected.

**Limit:** this is a heuristic. It cannot recognise well-known quotes, lyrics, numbers (such as the digits of pi) or
personal data. The safest choice is the generator.

### Generator

`pqkeep passphrase` draws from the operating system's random source with rejection sampling (no modulo bias) over
94 printable ASCII characters, or 85 without ambiguous ones (`0 O 1 l I | \` ' "`). The default is 32 characters
(about 210 bits), the length 24–256 (`pqkeep passphrase 40`). A candidate that breaks a rule is discarded entirely
and drawn again. The output shows the same conservative estimate as `pqkeep validate` (roughly 140–195 bits for 32
characters): the check cannot know that the characters are random.

### In code

- `Passphrase` is normalised, kept in `SecretBytes` (cleared on release) and has no `Debug` or `Clone`.
- `StrongPassphrase` can only be created through the check; the CLI protects keys only with it.
- The key container does not check the strength itself. Library callers without a `StrongPassphrase` must say so
  with `UncheckedPassphrase`; a plain `Passphrase` is refused at compile time.
- Passphrases are never read from command-line arguments or environment variables.

### Where the limits apply

| Path | Argon2id costs | Passphrase rules |
|---|---|---|
| `age keygen`, `age import`, `pgp keygen` | fixed profiles: 256 MiB, 3 passes, or 1 GiB, 4 passes | always |
| `age recipient`, `age decrypt`, `pgp decrypt`, `pgp sign`, `pgp export`, `pgp revoke` | from the file, refused outside the [bounds](KEY_CONTAINER.md#fields) before anything is derived | – (opens an existing file) |
| `rekey` | keeps those of the file | always for the new passphrase |
| Library: `KeyFile::generate`, `create`, `rekey` | chosen by the caller within the same bounds; `rekey` refuses to lower any of them | only with `StrongPassphrase` |
| Library: `KeyFile::unlock` | from the file, same bounds | – |

A key file with an unknown version, algorithm or field is refused as a whole. PQKeep never ignores a field it does
not know, for example a second factor, and opens the file with the passphrase alone.

## Unattended options

| Option | Effect |
|---|---|
| `--batch` | never asks; missing input ends with exit code 2 |
| `--passphrase-file PATH` | reads one line; regular file, not a link, at most 4 KiB, mode `600` or `400`, owned by the user or root |
| `--passphrase-stdin` | reads one line from standard input; not together with `--passphrase-file` |
| `--allow-unprotected-target` | permits secret output where others could read it; without it exit code 8 |
| `--allow-without-secretmem` | permits merely locked memory, with a warning ([INSTALL.md](INSTALL.md#locked-memory-memlock)) |

There are **no environment variables** for passphrases: they would be visible in `/proc`, crash reports and child
processes.

## Exit codes

Exit codes and the JSON schema are a **stable interface**: an incompatible change needs a new schema identifier.

| Code | `kind` | Meaning |
|---|---|---|
| 0 | `ok` | success |
| 1 | `error` | e.g. file missing, not a key file, input/output error |
| 2 | `usage` | wrong arguments, or missing input with `--batch` |
| 3 | `decrypt_failed` | wrong passphrase or key **or** tampering, deliberately not distinguished |
| 4 | `weak_passphrase` | new passphrase does not meet the rules |
| 5 | `target_exists` | output exists already |
| 6 | – | reserved |
| 7 | `invalid_signature` | `pgp verify`, `pgp decrypt --verify-with` |
| 8 | `unprotected_target` | secret output would be readable by others |

If standard output cannot be written, the exit code is 1; files already written are kept. A closed pipe
(`pqkeep man | head`) ends without a message.

## JSON output

`pqkeep inspect FILE --json` prints exactly one JSON object on one line. Only `inspect` offers JSON.

Every object has `schema` (`pqkeep-json/1`), `command`, `ok` (`true` exactly for exit code 0) and `exit_code`
(equal to the real exit code). On failure there is also `"error": {"code", "kind", "message"}`; `code` and `kind`
are stable, `message` is meant for people and may change.

| Field | Content |
|---|---|
| `file` | the file given |
| `type` | `key_file` |
| `algorithm`, `key_id`, `created_utc` | as in the [container](KEY_CONTAINER.md) |
| `metadata` | `name`, `organization`, `company`, `department`, `account_type`; `null` if not set |
| `kdf` | `memory_kib`, `iterations`, `parallelism` |
| `warnings` | list of texts |

`inspect` does not need the passphrase and therefore does **not** authenticate the file: whoever can change it can
change what `inspect` shows. `pqkeep age recipient` and `pqkeep pgp export` check it with the passphrase. Errors in the arguments
are reported as text on stderr with exit code 2, without JSON. Field order is not fixed, and new fields may be added
without a new schema identifier: ignore unknown ones. The output contains no secrets.
