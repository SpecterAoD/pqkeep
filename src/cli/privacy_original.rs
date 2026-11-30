//! DE: Originalnamen-Wiederherstellung mit vorab gesperrtem behaltenem Quellnamen.
//! EN: Original-name restoration with the retained source name locked in advance.

use super::{ArgMatches, Path, PublicKeyFile, Report, Unlock, files};

fn directory(source: &files::ConfidentialPath) -> pqkeep::Result<files::ConfidentialPath> {
    match source.parent()? {
        Some(parent) if !parent.expose().as_os_str().is_empty() => Ok(parent),
        _ => files::ConfidentialPath::from_path(Path::new(".")),
    }
}

/// DE: Originalnamen neben der Quelle verwenden; `--rename` waehlt ein freies Ziel.
/// EN: Restore the original name next to its source; `--rename` selects a free target.
pub(in crate::cli) fn decrypt_original(
    m: &ArgMatches,
    src: &Path,
    unlock: &Unlock<'_>,
    expected: Option<&PublicKeyFile>,
) -> (Option<files::ConfidentialPath>, pqkeep::Result<Report>) {
    // DE: Vor Entschluesselung sperren; Verweigerung erzeugt keine Ausgabe.
    // EN: Lock before decryption; refusal creates no output.
    let extra = match files::ConfidentialPath::from_path(src) {
        Ok(path) => path,
        Err(error) => return (None, Err(error)),
    };
    let dir = match directory(&extra) {
        Ok(path) => path,
        Err(error) => return (None, Err(error)),
    };
    let choose = |p: &Path| {
        if m.get_flag("rename") {
            files::choose_free_target(p)
        } else {
            files::ConfidentialPath::from_path(p).map(Some)
        }
    };
    let result = files::decrypt_original(src, dir.expose(), unlock, expected, &choose);
    match result {
        Ok((out, report)) => (Some(out), crate::cli::temps::also(extra).map(|()| report)),
        Err(e) => (None, Err(e)),
    }
}
