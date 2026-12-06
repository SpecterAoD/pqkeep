//! DE: Prüfen ohne Schreiben (#86): derselbe Weg wie beim Entschlüsseln – Header, Schlüssel,
//! alle Blöcke, Endmarke, Prüfsummen, Archivpfade (inkl. Doppel und Konflikte) –, der Klartext
//! läuft aber nur in einen Null-Ausgang. Es entstehen weder Ziel noch Temporärdateien.
//! EN: Checking without writing (#86): the same path as decrypting – header, key, all chunks, last
//! flag, checksums, archive paths (incl. duplicates and conflicts) – but the plaintext only goes
//! into a null sink. Neither a target nor temporary files are created.

use std::path::Path;

use super::{Report, Unlock, scan};
use crate::Result;
use crate::envelope::PublicKeyFile;

/// DE: Prüft `source` vollständig, ohne etwas zu schreiben; der Bericht zählt wie `decrypt`.
/// EN: Checks `source` completely without writing anything; the report counts like `decrypt`.
///
/// # Errors
/// DE/EN: wie / as [`super::decrypt`]: [`crate::Error::Decrypt`] (falscher Schlüssel/Manipulation /
/// wrong key/tampering), [`crate::Error::InvalidInput`] (Header, Archiv, Pfad, Prüfsumme, Schlüsselart,
/// Faktordatei / header, archive, path, checksum, key kind, factor file), [`crate::Error::Unsupported`],
/// [`crate::Error::Io`].
pub fn check(source: &Path, unlock: &Unlock<'_>) -> Result<Report> {
    check_with(source, unlock, None)
}

/// DE: Wie [`check`]; `signer` verlangt eine Signatur dieses Absenders. Bei sichtbaren Absendern
/// wird der Header vor der Schlüsselableitung verglichen; die Signatur wird nach dem Lesen des
/// Inhalts vor Erfolg geprüft. Die Identität eines verborgenen v4-Absenders
/// wird erst nach Entschlüsselung der Nutzdaten geprüft. Der Bericht nennt den geprüften Absender.
/// EN: Like [`check`]; `signer` requires a signature from that sender. For a visible sender, the
/// header is matched before key derivation; the signature is verified after consuming the body
/// and before success. A hidden v4 sender's identity is checked after decrypting
/// the payload. The report identifies the verified sender.
///
/// # Errors
/// DE/EN: wie [`check`]; [`crate::Error::InvalidSignature`].
pub fn check_with(
    source: &Path,
    unlock: &Unlock<'_>,
    signer: Option<&PublicKeyFile>,
) -> Result<Report> {
    scan::read(source, unlock, signer, |_| Ok(()))
}
