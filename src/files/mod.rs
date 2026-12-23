//! DE: Datei- und Ordnerverschlüsselung (SPEC §4a) und rohe v4-Ströme. Datei- und Ordnerinhalte
//! sind Archive; rohe Ströme enthalten keine Archiveinträge. Gelesen wird v1–v4. Ohne v4-Merkmal
//! ergibt ein unsignierter Zugang ohne Faktor v1, ein Faktor oder mehrere unsignierte Zugänge v2,
//! eine sichtbare Signatur v3. Ströme, PAD, ANON oder verborgene Absender ergeben v4.
//! Die Datei- und Stromfunktionen stehen nicht über die HTTP-API zur Verfügung.
//!
//! EN: File and directory encryption (SPEC §4a) and raw v4 streams. Files and directories use
//! archive entries; raw streams have none. Reads v1–v4. Without a v4 feature, unsigned output uses
//! v1 for one factorless slot and v2 with a factor or multiple slots. Visible signing uses v3.
//! Streams, PAD, ANON or hidden senders use v4. These operations are not available via the HTTP API.
//! See `docs/en/reference/FILE_FORMAT.md`.

mod age_io;
#[cfg(test)]
mod age_io_tests;
mod anon_v4;
mod archive;
#[cfg(all(test, target_os = "linux"))]
#[path = "case_397_tests.rs"]
mod case_397_tests;
mod check;
mod confidential_entries;
mod confidential_path;
mod confidential_text;
mod decrypt;
mod decrypt_options;
mod decrypt_v2;
mod encrypt;
mod encrypt_header;
mod encrypt_v2;
#[cfg(all(test, target_os = "linux"))]
#[path = "files_397_tests.rs"]
mod files_397_tests;
pub mod format;
pub mod format_v2;
pub mod format_v4;
mod leftover;
mod list;
#[cfg(test)]
mod locked_owner_tests;
mod original;
mod output;
mod output_entries;
mod output_guard;
pub mod paths;
mod pgp_cert;
#[cfg(test)]
mod pgp_cert_tests;
pub mod pgp_filter;
#[cfg(test)]
mod pgp_filter_tests;
mod pgp_io;
#[cfg(test)]
mod pgp_io_tests;
mod pgp_validity;
#[cfg(test)]
mod pgp_validity_tests;
mod pgp_verify;
#[cfg(all(test, target_os = "linux"))]
#[path = "probe_460_tests.rs"]
mod probe_460_tests;
#[cfg(all(test, target_os = "linux"))]
#[path = "race_338_fallback_tests.rs"]
mod race_338_fallback_tests;
#[cfg(all(test, target_os = "linux"))]
#[path = "race_338_fat_mask_tests.rs"]
mod race_338_fat_mask_tests;
#[cfg(test)]
#[path = "race_338_sources_tests.rs"]
mod race_338_sources_tests;
#[cfg(all(test, target_os = "linux"))]
#[path = "race_338_tests.rs"]
mod race_338_tests;
#[cfg(all(test, target_os = "linux"))]
#[path = "race_412_optin_tests.rs"]
mod race_412_optin_tests;
#[cfg(test)]
#[path = "race_source_tests.rs"]
mod race_source_tests;
#[cfg(test)]
#[path = "race_tests.rs"]
mod race_tests;
pub mod random_name;
#[cfg(test)]
#[path = "recovery_v4_tests.rs"]
mod recovery_v4_tests;
mod scan;
mod signed_io;
mod signer_v3;
mod slot_v2;
pub(crate) mod source_open;
mod stream_v4;
mod tail_v4;
mod walk;

use std::io::BufReader;
use std::path::Path;

pub use crate::fs_policy::allow_unprotected_target;
pub use crate::fsutil::set_temp_tag;
pub use age_io::{age_decrypt_file, age_encrypt_file, age_import_identity};
pub use check::{check, check_with};
pub use confidential_entries::ConfidentialEntries;
pub use confidential_path::ConfidentialPath;
pub use confidential_text::ConfidentialText;
pub use decrypt::{decrypt, decrypt_with};
pub use decrypt_options::{DecryptOptions, decrypt_with_options};
pub use encrypt::{
    encrypt, encrypt_many, encrypt_many_signed, encrypt_many_under, encrypt_many_with_options,
    encrypt_signed, encrypt_with_options,
};
pub use format::{Content, FileHeader, HeaderMode};
pub use format_v2::{HeaderV2, Slot};
pub use leftover::Leftover;
pub use list::{EntryKind, ListEntry, Listing, MAX_LIST_ENTRIES, MAX_LIST_PATH_BYTES, list};
pub use original::{ChooseTarget, decrypt_original, decrypt_original_with_options};
pub use pgp_cert::{dearmor, hex, load_certificate};
pub use pgp_io::{created_secs, pgp_decrypt_file, pgp_encrypt_file, pgp_export, pgp_sign_file};
pub use pgp_verify::{pgp_verify_file, pgp_verify_file_strict};
pub use random_name::{is_random_name, random_name, random_target};
pub use signed_io::SignedBy;
pub use signer_v3::Signer;
pub use slot_v2::MAX_RECIPIENTS;
pub use stream_v4::{encrypt_stream, encrypt_stream_to};
pub use walk::{SkipReason, Skipped};

use crate::Result;
use crate::crypto::factor::Factor;
use crate::crypto::kdf::KdfParams;
use crate::envelope::{PublicKeyFile, UnlockedKey};
use crate::security::{Passphrase, StrongPassphrase};

/// DE: Empfohlene Dateiendung. EN: Recommended file extension.
pub const EXTENSION: &str = "pqkf";

/// DE: Prüft ein geheimes Dateiziel vor der Eingabe, ohne Daten zu schreiben oder zu veröffentlichen.
/// Die echte Ausgabe prüft den Schutz später erneut; ein Wechsel dazwischen bleibt ein Fehler.
/// EN: Probes a secret file target before input without writing or publishing data. The real
/// output checks protection again, so a change between both checks remains an error.
///
/// # Errors
/// DE/EN: Fehler beim Anlegen oder Prüfen des leeren Probeobjekts / probe creation or check error.
pub fn probe_secret_file(target: &Path) -> Result<()> {
    // DE: Kurzer Basisname hält auch lange Windows-Zielnamen unter der Komponentengrenze.
    // EN: A short base keeps long Windows target names below the component limit.
    let probe = crate::fsutil::temp_path(&target.with_file_name(".pqkeep-probe"))?;
    let (output, file) = output::TempOutput::secret_file(&probe)?;
    drop(file);
    drop(output);
    Ok(())
}

/// DE: Entsprechende Vorprüfung für ein geheimes Ordnerziel.
/// EN: Equivalent preflight for a secret directory target.
///
/// # Errors
/// DE/EN: Fehler beim Anlegen oder Prüfen des leeren Probeordners / probe creation or check error.
pub fn probe_secret_dir(target: &Path) -> Result<()> {
    let probe = crate::fsutil::temp_path(&target.with_file_name(".pqkeep-probe"))?;
    let output = output::TempOutput::dir(&probe)?;
    // DE: Auch Dateien im Ordner müssen private Rechte bekommen (FAT: fmask und dmask getrennt).
    // EN: Child files must be private too (FAT has independent fmask and dmask).
    probe_secret_file(&output.path().join("child"))?;
    drop(output);
    Ok(())
}

/// DE: Zusätzliche Optionen beim Verschlüsseln (Format v4, `docs/en/reference/V4_DRAFT.md`); Standard = keine,
/// dann bleiben v1–v3 Byte für Byte gleich. Vorläufig bis #98.
/// EN: Additional options when encrypting (format v4, `docs/en/reference/V4_DRAFT.md`); default = none, then
/// v1–v3 stay byte for byte. Provisional until #98.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EncryptOptions {
    /// DE: PADMÉ-Füllung verrät weniger über die Inhaltslänge (#316).
    /// EN: PADMÉ padding reduces information leaked about content length (#316).
    pub pad: bool,
    /// DE: Anonyme Empfänger ohne ID, nur ML-KEM-1024 – **experimentell** (#316, #340).
    /// EN: Anonymous recipients without ID, ML-KEM-1024 only – **experimental** (#316, #340).
    pub anonymous: bool,
    /// DE: Absender nur im verschlüsselten Teil (braucht einen Signaturschlüssel, #316).
    /// EN: Sender only inside the encrypted part (needs a signing key, #316).
    pub hide_sender: bool,
}

/// DE: Schutz beim Verschlüsseln. EN: Protection when encrypting.
pub enum Protection<'a> {
    /// DE: Passphrase mit Argon2id-Parametern. EN: Passphrase with Argon2id parameters.
    Passphrase {
        /// DE: Geprüfte Passphrase. EN: Checked passphrase.
        passphrase: &'a StrongPassphrase,
        /// DE: KDF-Parameter. EN: KDF parameters.
        params: KdfParams,
    },
    /// DE: Öffentlicher ML-KEM-Schlüssel des Empfängers (`*.pub.json`).
    /// EN: Recipient's public ML-KEM key (`*.pub.json`).
    Recipient(&'a PublicKeyFile),
    /// DE: Mindestens ein Zugang: höchstens eine Passphrase (optional mit Faktor) und bis zu
    /// 64 Empfänger. Die Formatwahl hängt auch von Inhalt, Signatur und v4-Optionen ab.
    /// EN: At least one slot: at most one passphrase (optional factor) and up to 64 recipients.
    /// Format selection also depends on content, signing and v4 options.
    Slots {
        /// DE: Passphrase-Zugang. EN: Passphrase slot.
        passphrase: Option<PassphraseAccess<'a>>,
        /// DE: Öffentliche ML-KEM-Schlüssel der Empfänger (keine Doppel).
        /// EN: Recipients' public ML-KEM keys (no duplicates).
        recipients: &'a [&'a PublicKeyFile],
    },
}

/// DE: Passphrase-Zugang beim Verschlüsseln. EN: Passphrase slot when encrypting.
pub struct PassphraseAccess<'a> {
    /// DE: Geprüfte Passphrase. EN: Checked passphrase.
    pub passphrase: &'a StrongPassphrase,
    /// DE: KDF-Parameter. EN: KDF parameters.
    pub params: KdfParams,
    /// DE: Faktordatei, die zusätzlich nötig ist. EN: Factor file required in addition.
    pub factor: Option<&'a Factor>,
}

/// DE: Schlüssel zum Entschlüsseln. EN: Key for decrypting.
pub enum Unlock<'a> {
    /// DE: Passphrase für einen Zugang ohne Faktor; ein verlangter Faktor darf nicht fehlen.
    /// EN: Passphrase for a slot without a factor; omitting a required factor is an error.
    Passphrase(&'a Passphrase),
    /// DE: Passphrase und Faktordatei für einen Zugang mit Faktor (v2–v4). Ein unerwarteter
    /// Faktor wird abgewiesen, auch bei v1.
    /// EN: Passphrase and factor file for a factor slot (v2–v4). An unexpected factor is
    /// rejected, including on v1.
    PassphraseWithFactor {
        /// DE: Passphrase. EN: Passphrase.
        passphrase: &'a Passphrase,
        /// DE: Faktordatei. EN: Factor file.
        factor: &'a Factor,
    },
    /// DE: Entsperrter ML-KEM-Schlüssel. EN: Unlocked ML-KEM key.
    Key(&'a UnlockedKey),
}

/// DE: Bericht über einen Vorgang. EN: Report of an operation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    /// DE: Anzahl Dateien. EN: Number of files.
    pub files: u64,
    /// DE: Anzahl Ordner. EN: Number of directories.
    pub directories: u64,
    /// DE: Summe der Dateigrößen. EN: Total size of files.
    pub bytes: u64,
    /// DE: Übersprungene Einträge (nur beim Verschlüsseln). EN: Skipped entries (encrypting only).
    pub skipped: Vec<Skipped>,
    /// DE: Geprüfter Absender (Format v3 und v4, sichtbar oder verborgen; beim Entschlüsseln/Prüfen).
    /// EN: Verified sender (formats v3 and v4, visible or hidden; when decrypting/checking).
    pub signer: Option<SignedBy>,
}

/// DE: Liest nur den Header (ohne Schlüssel): Inhaltstyp, Schutzart, KDF-Parameter
/// bzw. Empfänger-ID – hilft, den richtigen Schlüssel zu finden. Nur v1; für v2 siehe
/// [`inspect_v2`].
/// EN: Reads only the header (no key): content type, protection, KDF parameters or
/// recipient ID – helps to find the right key. v1 only; for v2 see [`inspect_v2`].
///
/// # Errors
/// DE/EN: [`crate::Error::Io`], [`crate::Error::InvalidInput`], [`crate::Error::Unsupported`],
/// [`crate::Error::KdfParams`].
pub fn inspect(source: &Path) -> Result<FileHeader> {
    let mut reader = BufReader::new(source_open::open_regular(source)?);
    FileHeader::read(&mut reader)
}

/// DE: Wie [`inspect`], für Dateien im Format v2 (alle Zugänge, keine Geheimnisse).
/// EN: Like [`inspect`], for files in format v2 (all slots, no secrets).
///
/// # Errors
/// DE/EN: wie [`inspect`]; [`crate::Error::Unsupported`] auch für v1-Dateien / also for v1 files.
pub fn inspect_v2(source: &Path) -> Result<HeaderV2> {
    let mut reader = BufReader::new(source_open::open_regular(source)?);
    HeaderV2::read(&mut reader)
}

/// DE: Beginnt `source` mit der Kennung einer PQKeep-Datei? Kürzere Dateien: nein.
/// EN: Does `source` start with the magic of a `PQKeep` file? Shorter files: no.
///
/// # Errors
/// DE/EN: [`crate::Error::Io`]; [`crate::Error::InvalidInput`] `source` (keine reguläre Datei /
/// not a regular file).
pub fn is_encrypted(source: &Path) -> Result<bool> {
    use std::io::Read;
    let mut start = Vec::with_capacity(format::MAGIC.len());
    source_open::open_regular(source)?
        .take(format::MAGIC.len() as u64)
        .read_to_end(&mut start)?;
    Ok(start == format::MAGIC)
}
