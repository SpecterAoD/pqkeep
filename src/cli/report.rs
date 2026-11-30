//! DE: Vertrauliche Skip-Records bewusst für den CLI-Bericht ausleihen.
//! EN: Explicitly borrow confidential skip records for CLI report disclosure.
use super::{
    files_cmd::shown,
    io::{CliResult, Failure},
    text::Texts,
};
use pqkeep::{
    files::{Report, SkipReason},
    security::Lang,
};
use std::path::Path;

pub(super) fn print_report(
    t: &Texts,
    lang: Lang,
    verb: &str,
    out: &Path,
    report: &Report,
) -> CliResult {
    let fail = |error: pqkeep::Error| Failure::from_error(&error, lang);
    let mut entries = report.skipped().try_iter().map_err(fail)?;
    // DE: Alle Records vor der ersten Berichtsausgabe prüfen; Cursor ohne Allokation zurücksetzen.
    // EN: Validate every record before the first report output; rewind without allocating.
    for entry in entries.by_ref() {
        let entry = entry.map_err(fail)?;
        entry.path().map_err(fail)?;
        entry.reason().map_err(fail)?;
    }
    entries.rewind();
    println!("{verb}: {}", shown(out));
    println!(
        "{}: {} / {} / {}",
        t.msg_summary,
        report.files(),
        report.directories(),
        report.bytes()
    );
    for skipped in entries {
        let skipped = skipped.map_err(fail)?;
        let reason = match skipped.reason().map_err(fail)? {
            SkipReason::Symlink => t.skip_symlink,
            SkipReason::Special => t.skip_special,
            SkipReason::NonUtf8Name => t.skip_non_utf8,
            _ => t.skip_invalid,
        };
        eprintln!(
            "{}: {} ({reason})",
            t.msg_skipped,
            skipped.path().map_err(fail)?
        );
    }
    super::signing::print(lang, report.signer());
    super::temps::check(lang, out);
    Ok(())
}
