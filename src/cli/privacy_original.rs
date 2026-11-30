//! DE: Originalnamen-Wiederherstellung mit vorab gesperrtem behaltenem Quellnamen.
//! EN: Original-name restoration with the retained source name locked in advance.

use super::{ArgMatches, Path, PathBuf, PublicKeyFile, Report, Unlock, dir_of, files, free_target};

/// DE: Originalnamen neben der Quelle verwenden; `--rename` waehlt ein freies Ziel.
/// EN: Restore the original name next to its source; `--rename` selects a free target.
pub(in crate::cli) fn decrypt_original(
    m: &ArgMatches,
    src: &Path,
    unlock: &Unlock<'_>,
    expected: Option<&PublicKeyFile>,
) -> (Option<PathBuf>, pqkeep::Result<Report>) {
    // DE: Vor Entschluesselung sperren; Verweigerung erzeugt keine Ausgabe.
    // EN: Lock before decryption; refusal creates no output.
    let extra = match files::ConfidentialPath::from_path(src) {
        Ok(path) => path,
        Err(error) => return (None, Err(error)),
    };
    let choose = |p: &Path| {
        if m.get_flag("rename") {
            free_target(p)
        } else {
            Some(p.to_path_buf())
        }
    };
    let result = files::decrypt_original(src, &dir_of(src), unlock, expected, &choose);
    match result {
        Ok((out, report)) => (Some(out), crate::cli::temps::also(extra).map(|()| report)),
        Err(e) => (None, Err(e)),
    }
}
