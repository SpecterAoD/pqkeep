//! Rekey command texts.

pub(super) const ABOUT: &str = "Change a key file passphrase; keep the same key and ID";
pub(super) const AFTER: &str = "Example: pqkeep rekey jane.key.json --out jane.new.key.json\nReplace: pqkeep rekey jane.key.json --out jane.key.json --backup jane.old.key.json --force\nHidden input: old passphrase, new passphrase with confirmation. Stdin: exactly three lines (old, new, confirmation), then EOF. KDF and format stay unchanged. New outputs and backups require hard links. Replacement requires a new backup and confirmation; --force --yes for batch. Old copies keep their old protection. No power-loss guarantee. Details: docs/KEYS.md.";
pub(super) const OUT: &str = "New output path; same source path only with --force and --backup";
pub(super) const BACKUP: &str = "New separate backup of the old encrypted file; never overwritten";
pub(super) const STDIN: &str =
    "Three bounded stdin lines: old, new passphrase, confirmation; then EOF";
pub(super) const CHANGED: &str = "Passphrase protection renewed";
pub(super) const HINT: &str = "Old copies and backups remain usable with the old passphrase. Store safely; old copies are not revoked.";
pub(super) const INPUT: &str =
    "Invalid rekey input: three UTF-8 lines of at most 4 KiB each, then EOF required.";
pub(super) const PASS_FILE: &str = "rekey does not support --passphrase-file. Use hidden input or --passphrase-stdin with three lines.";
