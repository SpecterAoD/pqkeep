# Passphrase rules

**English** | [Deutsch](../../de/user/SECURITY_PASSPHRASE.md)

**Normalisation:** every passphrase is normalised with **Unicode NFKC** first, so equal-looking input
yields the same bytes on every platform. Length counts **Unicode characters after NFKC**, not bytes.

**Mandatory rules** (all applicable reasons reported at once, in German and English): 16–1024
characters; lowercase, uppercase, digit, special character (space and punctuation count as special,
umlauts as letters); no control characters; no repetition ≥ 4, sequence ≥ 4 or keyboard row ≥ 4
(QWERTZ/QWERTY, also reversed); common passwords/words (also leetspeak) must not make up ≥ ⅓;
estimated entropy ≥ 128 bits (up to 256 with `--min-bits`; why 128: Grover at most halves the bits and
each guess would need Argon2id on the quantum computer – even without that, 128 leaves ≥ 64 bits). Blocklisted words always reduce the estimate but only cause rejection
from one third upwards, so that ordinary sentences are not rejected for containing e.g. "test".

**Entropy estimate (word model):** single random characters count log2(pool); a letter run counts at most
like words (listed word ≈ 12.9 bits, +1 for capitals; unknown word 18 bits per started 10 letters);
digits log2(10); a repeated special/separator 1 bit; detected patterns 0. Bundled word lists (≈ 38,500
words): EFF (CC BY 4.0, approved exception), BIP-39 (10 languages, MIT), dys2p (German, BSD-3), Björn
Albers (German, MIT). "FIPS-140-validiert" ≈ 53 bits and "Hund-Katze-Maus-2024!" ≈ 70 bits are rejected
("consists mostly of words"); a 6-word sentence passes. Still a heuristic: quotes, lyrics or personal data
are not recognised; the built-in generator is the safest choice.

**Generator:** OS randomness, rejection sampling without modulo bias, 94 printable ASCII characters
(85 without ambiguous ones), default 32 characters ≈ 210 bits, length 24–256 (`pqkeep passphrase 40`); rating good ≥ 128, very strong ≥ 192 bits. `pqkeep passphrase` displays the same conservative estimate as `pqkeep validate` (roughly 140–195 bits for 32 characters), not the formula value. Candidates failing any
rule are discarded entirely; the displayed formula value is therefore marginally too high (well below
1 bit). Diceware with a self-made or public-domain word list is planned as a later update.

**In code:** `Passphrase` (normalised, zeroised, no `Debug`/`Clone`); `StrongPassphrase` only via the
check and required by `protect`; `unprotect` accepts any normalised `Passphrase`.
