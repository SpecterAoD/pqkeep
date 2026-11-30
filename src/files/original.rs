//! DE: Entschlüsseln unter dem Originalnamen aus dem Archiv (#315, zufällige äußere Namen).
//! Datei-Archiv: der eine Eintrag muss ein einzelner, portabler Name sein. Ordner-Archiv: alle
//! Einträge müssen unter **einem** obersten Ordner liegen (so schreibt `encrypt` mit zufälligem
//! Namen). Die Pfadregeln des Archivs gelten weiter; nichts wird überschrieben; veröffentlicht wird
//! erst nach vollständiger Prüfung.
//! EN: Decrypting under the original name from the archive (#315, random outer names). File
//! archive: the one entry must be a single portable name. Directory archive: all entries must lie
//! below **one** top-level directory (this is how `encrypt` writes with a random name). The archive
//! path rules still apply; nothing is overwritten; publishing happens only after full
//! verification.

use std::path::Path;

use super::decrypt::{fill_dir, first_file, open, write_file};
use super::format::Content;
use super::output::TempOutput;
use super::{ConfidentialPath, Report, Unlock, paths};
use crate::Result;
use crate::envelope::PublicKeyFile;

#[path = "original_root.rs"]
mod root;
use root::{Root, invalid as not_restorable};
#[path = "original_paths.rs"]
mod targets;
use targets::Targets;

/// DE: Wählt aus dem vorgeschlagenen Ziel das tatsächliche (z. B. freien Namen); `None` = keins.
/// EN: Picks the actual target from the proposed one (e.g. a free name); `None` = none.
pub type ChooseTarget<'a> = &'a dyn Fn(&Path) -> Result<Option<ConfidentialPath>>;

/// DE: Entschlüsselt `source` in den Ordner `dir` unter dem im Archiv gespeicherten Namen.
/// `choose` bestimmt das endgültige Ziel (z. B. nummeriert bei `--rename`). Liefert Ziel und
/// Bericht. Signaturprüfung wie [`super::decrypt_with`].
/// EN: Decrypts `source` into the directory `dir` under the name stored in the archive. `choose`
/// determines the final target (e.g. numbered with `--rename`). Returns target and report.
/// Signature check as [`super::decrypt_with`].
///
/// # Errors
/// DE/EN: wie [`super::decrypt_with`] / as [`super::decrypt_with`]; [`crate::Error::InvalidInput`]
/// `original_name` (kein einzelner Originalname im Archiv / no single original name in the
/// archive); [`crate::Error::Io`] `AlreadyExists` (kein freies Ziel / no free target).
pub fn decrypt_original(
    source: &Path,
    dir: &Path,
    unlock: &Unlock<'_>,
    signer: Option<&PublicKeyFile>,
    choose: ChooseTarget<'_>,
) -> Result<(ConfidentialPath, Report)> {
    let mut root = Root::empty()?;
    let mut targets = Targets::empty()?;
    let (mut archive, content, check) = open(source, unlock, signer)?;
    // DE: Temporärausgaben heißen nach der Quelle. EN: Temporary output is named after the source.
    targets.prepare(source, dir, choose)?;
    match content {
        // DE: Ein Strom trägt keinen Namen. EN: A stream carries no name.
        Content::Stream => Err(not_restorable()),
        Content::File => {
            let entry = first_file(&mut archive)?;
            let name = entry.path()?.expose()?;
            paths::validate_only(name)?;
            if name.contains('/') {
                return Err(not_restorable());
            }
            let target = targets.pick(name)?;
            let output = TempOutput::file_near(targets.base()?, target.expose())?;
            let report = write_file(&entry, archive, output, check)?;
            Ok((target, report))
        }
        Content::Directory => {
            let temp = TempOutput::scratch_dir(targets.base()?)?;
            let report = fill_dir(archive, temp.path(), check, |path, is_file| {
                root.observe(path, is_file)
            })?;
            let name = root.name()?;
            let target = targets.pick(name)?;
            temp.publish_child(name, target.expose())?;
            Ok((target, report))
        }
    }
}
