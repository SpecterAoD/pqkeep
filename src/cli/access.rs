//! DE: Welche Pfade ein CLI-Befehl in der Sandbox braucht. Gelesen wird nur, was als
//! Quelle/Schlüssel genannt ist; geschrieben nur im Ordner des Ziels (dort entstehen
//! auch die Temporärdateien). Fehlende Pfade werden vorab mit „nicht gefunden“
//! gemeldet, damit die Sandbox keine irreführende „Zugriff verweigert“-Meldung erzeugt.
//!
//! EN: Which paths a CLI command needs in the sandbox. Only what is named as
//! source/key is read; writing happens only in the target's directory (where the
//! temporary files are created as well). Missing paths are reported as "not found"
//! up front so the sandbox does not cause a misleading "permission denied".

use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use clap::ArgMatches;
use pqkeep::Error;
use pqkeep::hardening::sandbox::CliAccess;
use pqkeep::security::Lang;

use super::io::{CliResult, Failure};

/// DE: Ordner, in dem `path` entsteht (`.` für einen bloßen Dateinamen).
/// EN: Directory in which `path` is created (`.` for a bare file name).
fn parent(path: &Path) -> PathBuf {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
        .to_path_buf()
}

fn existing(path: PathBuf, lang: Lang) -> CliResult<PathBuf> {
    if path.exists() {
        Ok(path)
    } else {
        Err(Failure::from_error(&Error::Io(ErrorKind::NotFound), lang))
    }
}

fn path_arg(m: &ArgMatches, id: &str) -> Option<PathBuf> {
    m.get_one::<PathBuf>(id).cloned()
}

/// Passphrase file (global): just this one file, read only.
fn secret_files(lang: Lang, access: &mut CliAccess) -> CliResult {
    if let Some(p) = super::unattended::pass_file() {
        access.read.push(existing(p.to_path_buf(), lang)?);
    }
    Ok(())
}

fn initial(name: &str, m: &ArgMatches, lang: Lang) -> CliResult<CliAccess> {
    // DE: Bedienfehler vor „nicht gefunden“ melden. EN: Report usage errors before "not found".
    if name == "rekey" {
        super::rekey_cmd::check_input(lang)?;
    }
    let mut access = CliAccess::default();
    if name == "rekey"
        && let Some(backup) = path_arg(m, "backup")
    {
        access.write_dirs.push(existing(parent(&backup), lang)?);
    }
    secret_files(lang, &mut access)?;
    Ok(access)
}

fn age_access(m: &ArgMatches, lang: Lang, access: &mut CliAccess) -> CliResult<Option<PathBuf>> {
    let (_, sub) = m
        .subcommand()
        .ok_or_else(|| Failure::new(super::io::code::USAGE, ""))?;
    // DE/EN: Gelesen werden nur Quelle, Klartext-Identität (import) und Schlüssel / reads only.
    for id in ["source", "identity", "key", "signature", "cert"] {
        if let Ok(Some(read)) = sub.try_get_one::<PathBuf>(id) {
            access.read.push(existing(read.clone(), lang)?);
        }
    }
    // DE/EN: Empfänger-Zertifikate (pgp encrypt) / recipient certificates.
    if let Ok(Some(certs)) = sub.try_get_many::<PathBuf>("recipient") {
        for cert in certs {
            access.read.push(existing(cert.clone(), lang)?);
        }
    }
    Ok(sub.try_get_one::<PathBuf>("out").ok().flatten().cloned())
}

/// Permissions for a command. Every command runs in the sandbox.
pub fn for_command(name: &str, m: &ArgMatches, lang: Lang) -> CliResult<CliAccess> {
    let mut access = initial(name, m, lang)?;
    let target = match name {
        "inspect" | "rekey" => {
            if let Some(file) = path_arg(m, "file") {
                access.read.push(existing(file, lang)?);
            }
            m.try_get_one::<PathBuf>("out").ok().flatten().cloned()
        }
        "age" | "pgp" => age_access(m, lang, &mut access)?,
        _ => None,
    };
    if let Some(target) = target {
        access.write_dirs.push(existing(parent(&target), lang)?);
    }
    Ok(access)
}

#[cfg(test)]
#[path = "access_tests.rs"]
mod tests;
