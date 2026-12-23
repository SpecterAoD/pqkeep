//! File access shared by all formats: opening sources without races, writing outputs through
//! temporary files, leftovers of interrupted runs.

pub(crate) mod leftover;
pub(crate) mod output;
mod output_entries;
pub(crate) mod output_guard;
#[cfg(all(test, target_os = "linux"))]
mod probe_460_tests;
pub(crate) mod source_open;

use std::path::Path;

pub use crate::fs_policy::allow_unprotected_target;
pub use crate::fsutil::set_temp_tag;
pub use leftover::Leftover;

use crate::Result;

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
