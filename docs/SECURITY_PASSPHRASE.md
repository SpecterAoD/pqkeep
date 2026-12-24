# Passphrase rules

## Normalisation

Every passphrase is normalised with **Unicode NFKC** before anything else. Input that looks the same
therefore yields the same bytes on different systems and keyboards (for example "é" as one
character or as "e" + accent, full-width "Ａ" → "A", ligature "ﬁ" → "fi"). Length counts **Unicode
characters after NFKC**, not bytes ("ä" counts as 1). A composed emoji (for example a family) counts
several times.

## Mandatory rules (rejection with a reason)

| Rule | Reason code |
|---|---|
| at least 16, at most 1024 characters | `TooShort` / `TooLong` |
| lowercase letter, uppercase letter, digit, special character | `Missing…` |
| no control characters | `ControlCharacter` |
| no repetition ≥ 4 ("aaaa", also "AaAa") | `Repetition` |
| no sequence ≥ 4 ("1234", "abcd", "dcba") | `Sequence` |
| no keyboard row ≥ 4 (QWERTZ/QWERTY, also reversed) | `KeyboardPattern` |
| common passwords/words do not make up ≥ ⅓ (also leetspeak "P@ssw0rt") | `Blocklisted` |
| estimated entropy ≥ 128 bits (up to 256 with `--min-bits`) | `LowEntropy` |

All applicable reasons are reported **at once**, in German and English. Umlauts (ä, ö, ü, ß) count as
letters, spaces and punctuation as special characters.

**Blocklist threshold:** words from the list always reduce the estimated entropy. A passphrase is
rejected only when they make up at least one third of it. Otherwise ordinary sentences such as
"Mein Test: 7 Kühe, 3 Pferde & Hund!" would be rejected. The list is small and self-made (DE/EN); it does
not replace a check against large password lists.

## Why 128 bits? (post-quantum)

Against guessing a passphrase a quantum computer helps only through Grover's algorithm: it halves the
bits **at most** (80 → 40, 128 → 64 computationally). In practice every guess would have to run
Argon2id with ≥ 64 MiB on the quantum computer itself, one after the other – unrealistic as far as is
known today. Because the passphrase is nevertheless the weakest link compared with AES-256/ML-KEM, and
estimates for self-made passphrases tend to be too high, **≥ 128 bits** has applied since SPEC v2.9: even
without the protection of Argon2, ≥ 64 bits remain computationally. 128 bits correspond to about 20 random
characters or about 10 random words. Existing files stay readable; the check applies only on creation.

## Entropy estimate (word model)

Attackers guess words and patterns, not single letters. Therefore:

| Part | Value |
|---|---|
| single random character | log2(character pool), pool = sum of the classes present (26/26/10/33, non-ASCII 100) |
| run of letters | at most like words: a word from the lists ≈ 12.9 bits (+1 for capitals), an unknown word 18 bits per started 10 letters |
| digit | log2(10) ≈ 3.3 bits (years, PINs) |
| repeated special/separator character | 1 bit |
| detected patterns (repetition, sequence, keyboard, blocklist) | 0 bits |

**Word lists** (`crates/pqkeep-cli/data/wordlists/`, about 38,500 words): EFF (English, CC BY 4.0 – approved exception),
BIP-39 (10 languages, MIT), dys2p (German, following the EFF rules, BSD-3), Björn Albers (German, MIT).
Compound German words that appear in no list are caught by the "unknown word" model.

Examples: "FIPS-140-validiert" ≈ 53 bits, "Hund-Katze-Maus-2024!" ≈ 70 bits → rejected with the reason
"consists mostly of words". "Kaffee Tasse Wolke Garten Fenster Brot 7!" ≈ 105 bits → accepted.
Rule of thumb: about 6 words or random characters.

**Limit:** this remains a heuristic. It cannot recognise well-known quotes, lyrics or personal data
(names, birthdays). The safest choice is the built-in generator.

## Generator

- Randomness from the operating system, **rejection sampling** without modulo bias (checked
  completely for all alphabet sizes internally).
- Alphabet: 94 printable ASCII characters; optionally without ambiguous characters
  `0 O 1 l I | \` ' "` (85).
- Default 32 characters ≈ 210 bits (without ambiguous characters ≈ 205 bits), length 24–256
  (`pqkeep passphrase 40` or `--length 40`). Rating in the output: good ≥ 128 bits, very strong ≥ 192 bits.
- A candidate that does not satisfy all rules is discarded entirely and drawn again (uniform
  distribution over all valid passphrases). The formula value `log2(alphabet) × length` is therefore
  marginally too high (well below 1 bit).
- **Display:** `pqkeep passphrase` shows the same conservative estimate as `pqkeep validate` (roughly
  140–195 bits for 32 characters), not the formula value – the check cannot know that the characters are
  random and, for example, rates letter runs as words.
- Word-list variant (Diceware): a later update with a self-made or public-domain list.

## Protection in code

- `Passphrase`: normalised, kept in `SecretBytes` (zeroed on release), no `Debug`/`Clone`.
- `StrongPassphrase`: can only be created through the check. The CLI protects keys only with it.
- The key container does not check the strength itself. Library callers without a `StrongPassphrase` must say so
  with `UncheckedPassphrase`; a plain `Passphrase` is refused at compile time.
- Opening needs just a normalised `Passphrase` (`unprotect`), so existing data stays readable even if the rules
  change.
- Input never via command-line arguments or environment variables.
