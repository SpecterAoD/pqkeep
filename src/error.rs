//! DE: Zentrale Fehlertypen. Fehlertexte enthalten niemals Geheimnisse oder
//! Eingabedaten, nur die Fehlerart und ggf. einen festen Feldnamen.
//!
//! EN: Central error types. Error messages never contain secrets or input
//! data, only the kind of error and, where useful, a fixed field name.

use thiserror::Error as ThisError;

/// DE: Ergebnistyp der Bibliothek.
/// EN: Result type of the library.
pub type Result<T> = std::result::Result<T, Error>;

/// DE: Alle Fehler der Bibliothek. Texte sind zweisprachig (DE / EN).
/// EN: All library errors. Messages are bilingual (DE / EN).
#[derive(Debug, ThisError, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// DE: Secret-Speicher konnte nicht gesperrt werden; keine Verarbeitung.
    /// EN: Secret memory could not be locked; processing is refused.
    #[error("Geheimer Speicher konnte nicht gesperrt werden / secret memory could not be locked")]
    MemoryLock,
    /// DE: `SecretAlloc` ist nicht als globaler Allokator gesetzt (Feature `secret-alloc` aus); keine Verarbeitung.
    /// EN: `SecretAlloc` is not installed as the global allocator (feature `secret-alloc` off); processing is refused.
    #[error(
        "Allokator SecretAlloc fehlt (Feature secret-alloc oder #[global_allocator] static A: SecretAlloc = SecretAlloc;) / allocator SecretAlloc missing (feature secret-alloc or #[global_allocator] static A: SecretAlloc = SecretAlloc;)"
    )]
    AllocatorMissing,
    /// DE: Ungültige Eingabe; `field` ist ein fester Name, nie der Wert.
    /// EN: Invalid input; `field` is a fixed name, never the value.
    #[error("Ungültige Eingabe im Feld „{field}“ / invalid input in field '{field}'")]
    InvalidInput {
        /// DE: Name des Feldes. EN: Name of the field.
        field: &'static str,
    },

    /// DE: Kryptografische Operation fehlgeschlagen (bewusst ohne Details).
    /// EN: Cryptographic operation failed (deliberately without details).
    #[error("Kryptografische Operation fehlgeschlagen / cryptographic operation failed")]
    Crypto,

    /// DE: Entschlüsselung fehlgeschlagen: falsche Passphrase oder manipulierte Daten.
    /// Bewusst nicht unterscheidbar. EN: Decryption failed: wrong passphrase or
    /// tampered data. Deliberately indistinguishable.
    #[error(
        "Entschlüsselung fehlgeschlagen (falsche Passphrase oder manipulierte Daten) / decryption failed (wrong passphrase or tampered data)"
    )]
    Decrypt,

    /// DE: KDF-Parameter außerhalb der zulässigen Grenzen.
    /// EN: KDF parameters outside the permitted bounds.
    #[error("KDF-Parameter unzulässig / KDF parameters not permitted")]
    KdfParams,

    /// DE: Passphrase erfüllt die Regeln nicht (Details über `security::Rejection`).
    /// EN: Passphrase does not meet the rules (details via `security::Rejection`).
    #[error("Passphrase zu schwach / passphrase too weak")]
    WeakPassphrase,

    /// DE: Betriebssystem liefert keinen Zufall. EN: Operating system provides no randomness.
    #[error("Zufallsquelle nicht verfügbar / random source unavailable")]
    Rng,

    /// DE: Nicht unterstützte Version oder nicht unterstützter Algorithmus.
    /// EN: Unsupported version or algorithm.
    #[error("Nicht unterstützt / unsupported")]
    Unsupported,

    /// DE: Ein-/Ausgabefehler; nur die Fehlerart, kein Pfad.
    /// EN: I/O error; only the error kind, no path.
    #[error("Ein-/Ausgabefehler / I/O error: {0}")]
    Io(std::io::ErrorKind),

    /// DE: Signatur ungültig: Datei verändert, falscher Schlüssel oder manipulierte Signatur.
    /// Bewusst nicht unterscheidbar. EN: Signature invalid: file changed, wrong key or
    /// tampered signature. Deliberately indistinguishable.
    #[error("Signatur ungültig / signature invalid")]
    InvalidSignature,

    /// DE: Sandbox (Seccomp) konnte nicht aktiviert werden. EN: Sandbox (seccomp) could not be enabled.
    #[error(
        "Sandbox konnte nicht aktiviert werden (Diagnose: --no-sandbox) / sandbox could not be enabled (diagnosis: --no-sandbox)"
    )]
    Sandbox,
}

impl From<crate::hardening::memlock::LockError> for Error {
    fn from(_: crate::hardening::memlock::LockError) -> Self {
        Self::MemoryLock
    }
}

impl From<std::io::Error> for Error {
    fn from(err: std::io::Error) -> Self {
        // DE: Ablehnung wegen fremd beschreibbarem Ordner aus I/O-Hilfen (#338) behält ihre Bedeutung.
        // EN: A refusal for a foreign-writable directory from I/O helpers (#338) keeps its meaning.
        if err
            .get_ref()
            .and_then(|e| e.downcast_ref::<crate::fs_policy::SharedDirectory>())
            .is_some()
        {
            return Self::InvalidInput {
                field: "shared_directory",
            };
        }
        // DE: Nur die Art übernehmen, damit keine Pfade in Meldungen landen.
        // EN: Keep only the kind so that no paths end up in messages.
        Self::Io(err.kind())
    }
}
