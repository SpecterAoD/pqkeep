//! DE: Unbeaufsichtigter Betrieb (S3): `--passphrase-file <pfad>` und `--batch`. Die Passphrase-Datei
//! muss eine reguläre Datei sein (keine Verknüpfung), höchstens 4 KiB, eine Zeile; unter Linux nur für
//! den Eigentümer lesbar (keine Rechte für Gruppe/andere) und im Besitz des aufrufenden Benutzers oder
//! von root (systemd `LoadCredential=`). Windows: keine ACL-Prüfung ohne `unsafe` (dokumentierte Grenze).
//! `--batch` fragt nie nach, sondern bricht mit klarer Meldung ab. Keine Umgebungsvariablen.
//! EN: Unattended operation (S3): `--passphrase-file <path>` and `--batch`. The passphrase file must be a
//! regular file (no link), at most 4 KiB, one line; on Linux readable by the owner only (no group/other
//! permissions) and owned by the calling user or root (systemd `LoadCredential=`). Windows: no ACL check
//! without `unsafe` (documented limitation). `--batch` never prompts but aborts with a clear message.
//! No environment variables.

use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};

use clap::ArgMatches;
use pqkeep::crypto::SecretBytes;
use pqkeep::security::{Lang, Passphrase};

use super::io::{CliResult, Failure, code};

/// DE: Höchstgröße der Passphrase-Datei. EN: Maximum size of the passphrase file.
const MAX_FILE: u64 = 4096;

static BATCH: AtomicBool = AtomicBool::new(false);
static PASS_FILE: OnceLock<PathBuf> = OnceLock::new();

/// DE: Texte. EN: Texts.
struct UnattendedTexts {
    invalid: &'static str,
    perms: &'static str,
    conflict: &'static str,
    batch: &'static str,
}

static DE: UnattendedTexts = UnattendedTexts {
    invalid: "Passphrase-Datei ungültig (keine reguläre Datei, Verknüpfung, größer als 4 KiB, mehr als eine Zeile oder kein UTF-8).",
    perms: "Passphrase-Datei hat zu offene Rechte oder einen fremden Eigentümer – bitte „chmod 600“ (nur der eigene Benutzer bzw. root); unter Windows dürfen nur das eigene Konto, SYSTEM und Administratoren Zugriff haben.",
    conflict: "--passphrase-file und --passphrase-stdin schließen sich aus.",
    batch: "--batch: Eine Eingabe wäre nötig. Bitte --passphrase-file oder --passphrase-stdin bzw. --force --yes angeben.",
};

static EN: UnattendedTexts = UnattendedTexts {
    invalid: "Passphrase file invalid (not a regular file, a link, larger than 4 KiB, more than one line or not UTF-8).",
    perms: "Passphrase file has too open permissions or a foreign owner – please \"chmod 600\" (own user or root only); on Windows only the own account, SYSTEM and Administrators may have access.",
    conflict: "--passphrase-file and --passphrase-stdin are mutually exclusive.",
    batch: "--batch: input would be required. Please pass --passphrase-file or --passphrase-stdin, or --force --yes.",
};

fn texts(lang: Lang) -> &'static UnattendedTexts {
    if lang == Lang::De { &DE } else { &EN }
}

/// DE: Globale Optionen nach dem Parsen übernehmen. EN: Take over global options after parsing.
pub fn configure(m: &ArgMatches) {
    BATCH.store(m.get_flag("batch"), Ordering::Relaxed);
    if let Some(p) = m.get_one::<PathBuf>("passphrase-file") {
        let _ = PASS_FILE.set(p.clone());
    }
}

/// DE: Nie nachfragen? EN: Never prompt?
pub fn batch() -> bool {
    BATCH.load(Ordering::Relaxed)
}

/// DE: Fehler „Eingabe nötig“ im Batch-Modus. EN: "Input required" error in batch mode.
pub fn batch_failure(lang: Lang) -> Failure {
    Failure::new(code::USAGE, texts(lang).batch)
}

/// DE: Gesetzte Passphrase-Datei (für die Sandbox-Freigabe). EN: Configured passphrase file.
pub fn pass_file() -> Option<&'static Path> {
    PASS_FILE.get().map(PathBuf::as_path)
}

/// DE: Öffnen ohne Link-Folgen; ein Link ergibt `InvalidInput` (#338 Teil 3).
/// EN: Open without following links; a link yields `InvalidInput` (#338 part 3).
fn open(path: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // DE: O_NONBLOCK: eine FIFO ohne Schreiber blockiert das Öffnen nicht (reguläre Dateien
        //     lesen trotzdem normal). EN: O_NONBLOCK: a FIFO without writer does not block opening.
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    // DE/EN: FILE_FLAG_OPEN_REPARSE_POINT (ohne BACKUP_SEMANTICS / without BACKUP_SEMANTICS)
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(0x0020_0000);
    }
    match options.open(path) {
        #[cfg(target_os = "linux")]
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
            Err(std::io::ErrorKind::InvalidInput.into())
        }
        Err(e) => Err(e),
        Ok(file) => {
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                // DE/EN: FILE_ATTRIBUTE_REPARSE_POINT
                if file.metadata()?.file_attributes() & 0x400 != 0 {
                    return Err(std::io::ErrorKind::InvalidInput.into());
                }
            }
            Ok(file)
        }
    }
}

/// DE: Rechte und Eigentümer (Linux). EN: Permissions and owner (Linux).
#[cfg(target_os = "linux")]
// DE: Maske 0o077 (Gruppe/andere) ist lesbarer als `trailing_zeros`. EN: Mask is clearer.
#[allow(clippy::verbose_bit_mask, clippy::unnecessary_wraps)]
fn permissions_ok(_file: &fs::File, meta: &fs::Metadata) -> std::io::Result<bool> {
    use std::os::unix::fs::MetadataExt;
    let euid = rustix::process::geteuid().as_raw();
    Ok(meta.mode() & 0o077 == 0 && (meta.uid() == euid || meta.uid() == 0))
}

/// DE: Zugriffsliste und Eigentümer (Windows, #129): nur eigenes Konto, SYSTEM, Administratoren.
/// EN: Access list and owner (Windows, #129): own account, SYSTEM, Administrators only.
#[cfg(windows)]
fn permissions_ok(file: &fs::File, _meta: &fs::Metadata) -> std::io::Result<bool> {
    Ok(pqkeep_platform::file_access(file)?.private())
}

/// DE: Liest die Passphrase aus der Datei, falls `--passphrase-file` gesetzt ist.
/// EN: Reads the passphrase from the file if `--passphrase-file` is set.
pub fn read_pass_file(lang: Lang, from_stdin: bool) -> Option<CliResult<Passphrase>> {
    let path = pass_file()?;
    let s = texts(lang);
    if from_stdin {
        return Some(Err(Failure::new(code::USAGE, s.conflict)));
    }
    Some(read_checked(path, lang))
}

/// DE: Liest eine weitere Passphrase-Datei mit denselben Regeln (z. B. `--sign-passphrase-file`, #286).
/// EN: Reads another passphrase file with the same rules (e.g. `--sign-passphrase-file`, #286).
pub fn read_file(path: &Path, lang: Lang) -> CliResult<Passphrase> {
    read_checked(path, lang)
}

fn read_checked(path: &Path, lang: Lang) -> CliResult<Passphrase> {
    let s = texts(lang);
    let invalid = || Failure::new(code::USAGE, s.invalid);
    let io = |e: std::io::Error| Failure::from_error(&e.into(), lang);
    // DE: Vor dem Öffnen: nur reguläre Dateien (keine Verknüpfung, FIFO, Gerät, Socket).
    // EN: Before opening: regular files only (no link, FIFO, device, socket).
    if !fs::symlink_metadata(path)
        .map_err(io)?
        .file_type()
        .is_file()
    {
        return Err(invalid());
    }
    let file = open(path).map_err(|_| invalid())?;
    let meta = file.metadata().map_err(io)?;
    if !meta.is_file() {
        return Err(invalid());
    }
    if !permissions_ok(&file, &meta).map_err(io)? {
        return Err(Failure::new(code::USAGE, s.perms));
    }
    let mut buf = SecretBytes::zeroed(usize::try_from(MAX_FILE + 1).map_err(|_| invalid())?)
        .map_err(|e| Failure::from_error(&e, lang))?;
    let mut file = file;
    let mut len = 0;
    while len < buf.len() {
        match file.read(&mut buf.expose_mut()[len..]) {
            Ok(0) => break,
            Ok(n) => len += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(io(e)),
        }
    }
    if len as u64 > MAX_FILE {
        return Err(invalid());
    }
    if buf.expose()[..len].ends_with(b"\n") {
        len -= 1;
        if buf.expose()[..len].ends_with(b"\r") {
            len -= 1;
        }
    }
    let line = &buf.expose()[..len];
    if line.contains(&b'\n') || line.contains(&b'\r') {
        return Err(invalid());
    }
    let text = std::str::from_utf8(line).map_err(|_| invalid())?;
    Passphrase::new(text).map_err(|e| Failure::from_error(&e, lang))
}

#[cfg(test)]
#[path = "unattended_tests.rs"]
mod unattended_tests;
