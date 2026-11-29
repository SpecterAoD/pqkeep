//! DE: Explizite Archivliste; Ausgabe erst nach vollständiger Core-Prüfung.
//! EN: Explicit archive listing; output only after complete core verification.

use std::io::Write;
use std::path::PathBuf;

use clap::{ArgMatches, Command, value_parser};
use pqkeep::files::{self, EntryKind, Listing};
use pqkeep::security::Lang;
use pqkeep::security::output::DisclosureWriter;
use serde_json::Value;

use super::args::{base, flag, opt, path};
use super::io::{CliResult, Failure, code};
use super::list_text::texts;
use super::text::Texts;
use super::unlock::Access;

/// DE: Eigenes Schema, weil nur list bewusst Archivpfade zeigt.
/// EN: Separate schema because only list deliberately exposes archive paths.
pub const SCHEMA: &str = "pqkeep-list/1";

pub fn command(lang: Lang) -> Command {
    let t = super::text::texts(lang);
    let s = texts(lang);
    base("list", s.about, s.after, lang)
        .arg(path("source", s.source))
        .arg(
            opt("key", t.arg_key)
                .short('k')
                .value_parser(value_parser!(PathBuf)),
        )
        .arg(flag("passphrase-stdin", t.arg_passphrase_stdin))
        .arg(super::factor_cmd::arg(lang))
        .arg(flag("json", s.json))
}

fn load(t: &Texts, lang: Lang, m: &ArgMatches) -> CliResult<Listing> {
    let source = super::files_cmd::source(m);
    let fail = |e| Failure::from_error(&e, lang);
    let access = Access::read(&source).map_err(fail)?;
    let opened = super::unlock::for_decrypt(
        t,
        lang,
        m,
        access.use_key(m.get_one::<PathBuf>("key").is_some()),
        access.passphrase,
    )?;
    files::list(&source, &opened.get()).map_err(fail)
}

/// DE: Textausgabe nach erfolgreicher Authentisierung; Schreibfehler bleiben Fehler.
/// EN: Text output after successful authentication; write failures remain errors.
pub fn run(t: &Texts, lang: Lang, m: &ArgMatches) -> CliResult {
    let listing = load(t, lang, m)?;
    let mut out =
        super::secret_input::stdout_file().map_err(|e| Failure::from_error(&e.into(), lang))?;
    write_text(&mut out, &listing, lang).map_err(|e| Failure::from_error(&e.into(), lang))
}

fn write_text(out: &mut impl Write, listing: &Listing, lang: Lang) -> std::io::Result<()> {
    let s = texts(lang);
    let mut entries = listing
        .entries()
        .try_iter()
        .map_err(|_| protected_output_error())?;
    for entry in entries.by_ref() {
        entry.path.expose().map_err(|_| protected_output_error())?;
    }
    entries.rewind();
    let mut out = DisclosureWriter::new(out).map_err(|_| protected_output_error())?;
    out.write_text(s.verified)?;
    out.write_text("\n")?;
    for entry in entries {
        text_entry(&mut out, entry, s.file, s.directory)?;
    }
    out.write_text(super::text::texts(lang).msg_summary)?;
    out.write_text(": ")?;
    let r = listing.report();
    out.write_u64(r.files())?;
    out.write_text(" / ")?;
    out.write_u64(r.directories())?;
    out.write_text(" / ")?;
    out.write_u64(r.bytes())?;
    out.write_text("\n")?;
    out.flush()
}

fn protected_output_error() -> std::io::Error {
    std::io::Error::other("protected listing output unavailable")
}

fn text_entry<'a, W: Write>(
    out: &mut DisclosureWriter<'a, W>,
    entry: &'a files::ListEntry,
    file: &str,
    directory: &str,
) -> std::io::Result<()> {
    out.write_text(match entry.kind {
        EntryKind::File => file,
        EntryKind::Directory => directory,
    })?;
    out.write_text("\t")?;
    match entry.bytes {
        Some(bytes) => out.write_u64(bytes)?,
        None => out.write_text("-")?,
    }
    out.write_text("\t")?;
    out.write_debug_string(entry.path.expose().map_err(|_| protected_output_error())?)?;
    out.write_text("\n")
}

/// DE: Nur geprüfte Metadaten, keine Nutzdaten oder Absenderzusage.
/// EN: Verified metadata only, no payload or sender-identity claim.
pub fn run_json(t: &Texts, lang: Lang, m: &ArgMatches) -> CliResult {
    let listing = match load(t, lang, m) {
        Ok(listing) => listing,
        Err(error) => return super::json_out::failed("list", &error),
    };
    let source = super::files_cmd::source(m);
    let source = files::ConfidentialText::from_os_lossy(source.as_os_str())
        .map_err(|e| Failure::from_error(&e, lang))?;
    let mut out =
        super::secret_input::stdout_file().map_err(|e| Failure::from_error(&e.into(), lang))?;
    super::list_json::write(
        &mut out,
        &listing,
        source.expose().map_err(|e| Failure::from_error(&e, lang))?,
    )
    .map_err(|_| Failure::new(code::ERROR, "Ausgabe fehlgeschlagen / output failed"))
}

/// DE: Fallible Ausgabe auch für frühe JSON-Fehler. EN: Fallible output for early JSON errors too.
pub(super) fn emit_json(value: &Value) -> CliResult {
    let mut out = super::secret_input::stdout_file()
        .map_err(|_| Failure::new(code::ERROR, "Ausgabe fehlgeschlagen / output failed"))?;
    write_json(&mut out, value)
        .map_err(|_| Failure::new(code::ERROR, "Ausgabe fehlgeschlagen / output failed"))
}

fn write_json(out: &mut impl Write, value: &Value) -> std::io::Result<()> {
    serde_json::to_writer(&mut *out, value).map_err(std::io::Error::other)?;
    out.write_all(b"\n")?;
    out.flush()
}

pub(super) fn message(field: &str) -> Option<&'static str> {
    (field == "list_limit").then_some("Archivliste überschreitet 10.000 Einträge oder 16 MiB Pfadbytes / archive listing exceeds 10,000 entries or 16 MiB of path bytes")
}

#[cfg(test)]
#[path = "list_cmd_tests.rs"]
mod tests;
