//! DE: `decrypt --case-sensitive` und Meldungen zu Namen, die sich nur in der Groß-/Kleinschreibung
//! unterscheiden (#397). EN: `decrypt --case-sensitive` and messages for names differing only in
//! case (#397).

use std::path::Path;

use clap::{Arg, ArgMatches};
use pqkeep::envelope::PublicKeyFile;
use pqkeep::files::{self, DecryptOptions, Report, Unlock};
use pqkeep::security::Lang;

use super::args::flag;

const CASE_SENSITIVE: &str = "case-sensitive";

/// DE: Argument für `decrypt`. EN: Argument for `decrypt`.
pub fn arg(lang: Lang) -> Arg {
    let help = match lang {
        Lang::De => {
            "Archive annehmen, deren Namen sich nur in der Groß-/Kleinschreibung unterscheiden (ältere Archive aus Linux-Ordnern); das Ziel muss die Schreibweise unterscheiden"
        }
        Lang::En => {
            "Accept archives with names that differ only in case (older archives from Linux directories); the target must distinguish case"
        }
    };
    flag(CASE_SENSITIVE, help)
}

pub fn options(m: &ArgMatches) -> DecryptOptions {
    DecryptOptions::default().case_sensitive(m.get_flag(CASE_SENSITIVE))
}

/// DE: Entschlüsselt mit den Optionen des Aufrufs. EN: Decrypts with the options of the call.
pub fn decrypt(
    m: &ArgMatches,
    src: &Path,
    out: &Path,
    unlock: &Unlock<'_>,
    expected: Option<&PublicKeyFile>,
) -> pqkeep::Result<Report> {
    files::decrypt_with_options(src, out, unlock, expected, options(m))
}

/// DE: Meldungen zu Feldnamen der Bibliothek. EN: Messages for library field names.
pub fn message(field: &str) -> Option<&'static str> {
    match field {
        "case_collision" => Some(
            "Namen in der Quelle unterscheiden sich nur in der Groß-/Kleinschreibung; ein solches Archiv ließe sich nicht überall entpacken – nichts geschrieben, bitte umbenennen (Suche: find ORDNER | sort -f | uniq -Di) / names in the source differ only in case; such an archive could not be extracted everywhere – nothing written, please rename (search: find DIRECTORY | sort -f | uniq -Di)",
        ),
        "path_conflict" => Some(
            "Das Archiv enthält einen Pfad doppelt (evtl. nur in anderer Groß-/Kleinschreibung) oder einen Eintrag unterhalb einer Datei – nichts geschrieben; ein eigenes älteres Archiv aus einem Linux-Ordner liest decrypt --case-sensitive / the archive contains a path twice (possibly only in different case) or an entry below a file – nothing written; decrypt --case-sensitive reads an older archive of your own from a Linux directory",
        ),
        "case_insensitive_target" => Some(
            "Das Ziel unterscheidet Groß- und Kleinschreibung nicht (z. B. FAT); mit --case-sensitive bitte ein anderes Ziel wählen – nichts geschrieben / the target does not distinguish case (e.g. FAT); with --case-sensitive please choose another target – nothing written",
        ),
        _ => None,
    }
}
