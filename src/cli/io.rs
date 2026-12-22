//! DE: Ein-/Ausgabe der CLI: Passphrase verdeckt oder aus Stdin (nie Argument/
//! Umgebungsvariable), Bestätigungen, Fehlercodes, lokalisierte Fehlermeldungen.
//! EN: CLI input/output: passphrase hidden or from stdin (never argument/
//! environment variable), confirmations, exit codes, localised error messages.

use std::io::IsTerminal;
use std::path::Path;
use std::process::ExitCode;

use dialoguer::Confirm;
use dialoguer::theme::Theme;
use pqkeep::Error;
use pqkeep::security::{Lang, Passphrase};
use zeroize::Zeroize;

use super::text::Texts;

/// DE: Wie das Standard-Design von dialoguer, aber mit lokalisiertem „Fehler:“ statt festem
/// englischem „error:“ (#256).
/// EN: Like dialoguer's default theme, but with a localised "Error:" instead of a fixed
/// English "error:" (#256).
struct LocalTheme(&'static str);

impl Theme for LocalTheme {
    fn format_error(&self, f: &mut dyn std::fmt::Write, err: &str) -> std::fmt::Result {
        write!(f, "{}: {err}", self.0)
    }
}

pub(super) fn confirmation_error(t: &Texts) -> String {
    let mut out = String::new();
    let _ = LocalTheme(t.msg_error).format_error(&mut out, t.prompt_mismatch);
    out
}

/// DE: Exit-Codes (siehe Hilfe). EN: Exit codes (see help).
pub mod code {
    /// DE/EN: Erfolg / success.
    pub const OK: u8 = 0;
    /// DE/EN: Fehler / error.
    pub const ERROR: u8 = 1;
    /// DE/EN: Bedienfehler / usage error.
    pub const USAGE: u8 = 2;
    /// DE/EN: Entschlüsselung fehlgeschlagen / decryption failed.
    pub const DECRYPT: u8 = 3;
    /// DE/EN: Passphrase zu schwach / passphrase too weak.
    pub const WEAK: u8 = 4;
    /// DE/EN: Ziel existiert / target exists.
    pub const EXISTS: u8 = 5;
    /// DE: Reserviert: früher „keine Fenster möglich“ (Kontextmenü, eingefroren); wird nicht mehr
    /// vergeben und nicht neu belegt (stabile Schnittstelle).
    /// EN: Reserved: formerly "no windows possible" (context menu, frozen); no longer issued and
    /// never reused (stable interface).
    pub const NO_WINDOWS: u8 = 6;
    /// DE/EN: Signatur ungültig / signature invalid (`verify`).
    pub const INVALID: u8 = 7;
    /// DE/EN: Ziel ohne wirksame private Rechte / unprotected target.
    pub const UNPROTECTED_TARGET: u8 = 8;
}

/// DE: Fehler der CLI mit Exit-Code. EN: CLI error with exit code.
pub struct Failure {
    pub code: u8,
    pub message: String,
}

impl Failure {
    pub fn new(code: u8, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    /// DE: Aus Bibliotheksfehler, Meldung in der gewählten Sprache.
    /// EN: From a library error, message in the chosen language.
    pub fn from_error(err: &Error, lang: Lang) -> Self {
        use std::io::ErrorKind;
        let code = match err {
            Error::Decrypt => code::DECRYPT,
            Error::WeakPassphrase => code::WEAK,
            Error::InvalidSignature => code::INVALID,
            Error::InvalidInput {
                field: "readable_by_others",
            } => code::UNPROTECTED_TARGET,
            Error::Io(ErrorKind::AlreadyExists) => code::EXISTS,
            // DE: Option fehlt oder ist überflüssig. EN: Option missing or superfluous.
            Error::InvalidInput {
                field: "factor_required" | "factor_unused",
            } => code::USAGE,
            Error::InvalidInput { field } if super::pgp_messages::invalid_signature(field) => {
                code::INVALID
            }
            _ => code::ERROR,
        };
        let text = match err {
            Error::Io(ErrorKind::AlreadyExists) => {
                "Ziel existiert bereits, nichts überschrieben – anderes Ziel mit -o/--out, bei encrypt/decrypt auch --rename / target already exists, nothing overwritten – choose another target with -o/--out, for encrypt/decrypt also --rename"
                    .to_owned()
            }
            Error::MemoryLock => super::memlock_hint::message(),
            Error::Io(ErrorKind::NotFound) => {
                "Datei oder Ordner nicht gefunden / file or directory not found".to_owned()
            }
            Error::Io(ErrorKind::PermissionDenied) => {
                "Zugriff verweigert / permission denied".to_owned()
            }
            Error::Io(kind) => format!("Ein-/Ausgabefehler ({kind}) / I/O error ({kind})"),
            Error::InvalidInput { field } => super::factor_cmd::message(field)
                .or_else(|| super::recipients::message(field))
                .or_else(|| super::rekey_cmd::message(field))
                .or_else(|| super::list_cmd::message(field))
                .or_else(|| super::privacy::message(field))
                .or_else(|| super::hidden_sender::message(field))
                .or_else(|| super::case_cmd::message(field))
                .or_else(|| super::pgp_messages::message(field))
                .or_else(|| source_message(field))
                .map_or_else(|| err.to_string(), str::to_owned),
            other => other.to_string(),
        };
        Self::new(code, localize(&text, lang))
    }
}

/// DE: Meldung zu einer während des Verschlüsselns geänderten Quelle (#338).
/// EN: Message for a source that changed while encrypting (#338).
fn source_message(field: &str) -> Option<&'static str> {
    match field {
        "source_changed" => Some(
            "Eine Quelle hat sich während des Verschlüsselns geändert (z. B. gegen einen Symlink getauscht) – abgebrochen, nichts geschrieben / a source changed while encrypting (e.g. swapped for a symlink) – aborted, nothing written",
        ),
        "source" => Some(
            "Quelle ist keine reguläre Datei (bei encrypt: Datei oder Ordner), sondern z. B. eine benannte Pipe oder ein Gerät / the source is not a regular file (for encrypt: file or directory) but e.g. a named pipe or a device",
        ),
        "shared_directory" => Some(
            "Der Zielordner ist für andere Konten beschreibbar; dort kann PQKeep diese Datei nicht sicher schreiben oder ersetzen – nichts geschrieben, bitte einen eigenen Ordner wählen; Wechseldatenträger mit umask=077 einhängen, bei ntfs3 einen privaten Unterordner (mkdir -m 700) nutzen (#338) / the target directory is writable by other accounts; PQKeep cannot safely write or replace this file there – nothing written, please choose a directory of your own; mount removable media with umask=077, on ntfs3 use a private subdirectory (mkdir -m 700) (#338)",
        ),
        "token_permissions" => Some(
            "Die Token-Datei gehört einem fremden Konto oder andere Konten dürfen sie ändern – wer sie ändert, erhält API-Zugang; bitte nur für das eigene Konto beschreibbar machen (Linux: chmod 600; Windows: nur eigenes Konto, SYSTEM, Administratoren) (#129) / the token file belongs to a foreign account or other accounts may change it – whoever changes it gains API access; make it writable by your own account only (Linux: chmod 600; Windows: own account, SYSTEM, Administrators only) (#129)",
        ),
        "readable_by_others" => Some(
            "Am Ziel könnten andere Konten die Ausgabe lesen (z. B. FAT-Datenträger mit fmask/dmask 022) – diese Ausgabe wurde nicht geschrieben; bitte einen eigenen Ordner, umask=077 oder ausdrücklich --allow-unprotected-target wählen / other accounts could read the output at the target (e.g. a FAT medium with fmask/dmask 022) – this output was not written; choose a private directory, umask=077, or explicitly pass --allow-unprotected-target",
        ),
        _ => None,
    }
}

/// DE: Wählt aus „Deutsch / English“ den passenden Teil. EN: Picks the matching part.
pub fn localize(text: &str, lang: Lang) -> String {
    match (text.split_once(" / "), lang) {
        (Some((de, _)), Lang::De) => de.to_owned(),
        (Some((_, en)), Lang::En) => en.to_owned(),
        (None, _) => text.to_owned(),
    }
}

pub type CliResult<T = ()> = Result<T, Failure>;

/// DE: Liest eine Passphrase (verdeckt oder Stdin); `confirm` fragt zweimal.
/// EN: Reads a passphrase (hidden or stdin); `confirm` asks twice.
pub fn read_passphrase(
    t: &Texts,
    lang: Lang,
    from_stdin: bool,
    confirm: bool,
) -> CliResult<Passphrase> {
    let prompt = if confirm {
        t.prompt_new_passphrase
    } else {
        t.prompt_passphrase
    };
    read_passphrase_as(t, lang, from_stdin, confirm, prompt)
}

/// DE: Wie [`read_passphrase`], mit eigenem Eingabetext. EN: Like [`read_passphrase`] with own prompt.
pub fn read_passphrase_as(
    t: &Texts,
    lang: Lang,
    from_stdin: bool,
    confirm: bool,
    prompt_text: &str,
) -> CliResult<Passphrase> {
    if let Some(result) = super::unattended::read_pass_file(lang, from_stdin) {
        return result;
    }
    if from_stdin {
        let bytes = super::secret_input::stdin_line(lang)?;
        super::secret_input::passphrase(&bytes, lang)
    } else {
        if super::unattended::batch() {
            return Err(super::unattended::batch_failure(lang));
        }
        if !std::io::stdin().is_terminal() {
            return Err(Failure::new(code::USAGE, t.msg_no_tty));
        }
        super::terminal_secret::password(t, lang, prompt_text, confirm)
    }
}

/// DE: Liest eine neue Passphrase zweimal von stdin (je eine Zeile) und vergleicht im eigenen
/// (sandboxed) Prozess – für das Passwortfenster des Kontextmenüs.
/// EN: Reads a new passphrase twice from stdin (one line each) and compares in this own
/// (sandboxed) process – for the context menu's password window.
pub fn read_confirmed_stdin(t: &Texts, lang: Lang) -> CliResult<Passphrase> {
    let first = super::secret_input::stdin_line(lang)?;
    let second = super::secret_input::stdin_line(lang)?;
    if first.expose() != second.expose() {
        return Err(Failure::new(code::USAGE, t.prompt_mismatch));
    }
    super::secret_input::passphrase(&first, lang)
}

/// DE: Klärt, ob ein vorhandenes Ziel ersetzt werden darf. EN: Decides whether an existing target may be replaced.
pub fn allow_overwrite(
    t: &Texts,
    lang: Lang,
    path: &Path,
    force: bool,
    yes: bool,
) -> CliResult<bool> {
    if !path.exists() || !force {
        return Ok(false);
    }
    if yes {
        return Ok(true);
    }
    if super::unattended::batch() {
        return Err(super::unattended::batch_failure(lang));
    }
    if !std::io::stdin().is_terminal() {
        return Err(Failure::new(code::USAGE, t.msg_no_tty));
    }
    let ok = Confirm::new()
        .with_prompt(t.prompt_overwrite)
        .default(false)
        .interact()
        .map_err(|_| Failure::new(code::ERROR, t.msg_aborted))?;
    if ok {
        Ok(true)
    } else {
        Err(Failure::new(code::EXISTS, t.msg_aborted))
    }
}

/// DE: Fingerabdruck lesbar in Vierergruppen. EN: Fingerprint readable in groups of four.
pub fn fingerprint(hex: &str) -> String {
    let mut out = String::with_capacity(hex.len() + hex.len() / 4);
    for (i, c) in hex.chars().enumerate() {
        if i > 0 && i % 4 == 0 {
            out.push(' ');
        }
        out.push(c);
    }
    out
}

/// DE: Beendet mit Code; Fehlermeldung auf Stderr. EN: Exits with code; error message on stderr.
pub fn finish(result: CliResult, t: &Texts) -> ExitCode {
    match result {
        Ok(()) => ExitCode::from(code::OK),
        Err(mut f) => {
            // DE: Leere Meldung = Details wurden bereits ausgegeben.
            // EN: Empty message = details have already been printed.
            if !f.message.is_empty() {
                eprintln!("{}: {}", t.msg_error, f.message);
            }
            f.message.zeroize();
            ExitCode::from(f.code)
        }
    }
}

#[cfg(test)]
#[path = "io_tests.rs"]
mod io_tests;
