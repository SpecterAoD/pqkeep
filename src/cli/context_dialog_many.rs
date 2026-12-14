//! DE: Fenster-Ablauf für mehrere Dateien: „jede einzeln“ oder „ein Container“ (Name vorgeschlagen,
//! frei änderbar), Passphrase bzw. Empfänger nur einmal, ein Kindprozess, Fortschritt mit
//! Abbrechen, Zusammenfassung am Ende. Wiederholen nur, wenn noch nichts geschrieben wurde
//! (zu schwache oder ungleiche Passphrase).
//! EN: Window flow for several files: "each separately" or "one container" (name suggested, freely
//! editable), passphrase or recipient only once, one child process, progress with cancel, summary
//! at the end. Retry only if nothing was written yet (too weak or mismatched passphrase).

use std::path::{Path, PathBuf};

use super::context::utf8;
use super::context_child::{ConsentScope, Outcome, set_unprotected_target};
use super::context_dialog::{Ui, cancelled};
use super::context_many::{all_pqkf, container_default, container_target, selection_dir};
use super::factor_cmd::FLAG;
use super::factor_ui::{Ask, for_decrypt};
use super::files_cmd::default_encrypted;
use super::io::{CliResult, Failure, code};
use super::many_text::{ManyTexts, many_texts};
use super::recipients_ui;

/// DE: Höchstzahl an Versuchen. EN: Maximum number of attempts.
const ATTEMPTS: usize = 3;

/// DE: Bis zu so vielen Dateien wird jede einzeln aufgeführt. EN: Up to this many files are listed.
const LIST_MAX: usize = 20;

/// DE: Zusammenfassung (letzte Zeile der Ausgabe) und – bei wenigen Dateien – je Datei „OK: name“;
/// Fehler je Datei stehen in den Meldungen des Kindprozesses.
/// EN: Summary (last output line) and – for few files – "OK: name" per file; per-file errors are in
/// the child's messages.
fn summary(out: &str, done: &[String]) -> String {
    let mut text = out.lines().last().unwrap_or_default().to_owned();
    if !done.is_empty() && done.len() <= LIST_MAX {
        text.push('\n');
        for name in done {
            text.push_str("\nOK: ");
            text.push_str(name);
        }
    }
    text
}

fn confirm_unprotected(ui: &Ui<'_>, msg: String, allowed: &mut bool) -> Option<CliResult> {
    let warning = super::unprotected_target::warning(ui.lang);
    if ui.dlg.question_no(warning) {
        set_unprotected_target(true);
        *allowed = true;
        None
    } else {
        Some(Err(Failure::new(code::UNPROTECTED_TARGET, msg)))
    }
}

/// DE: Ergebnis anzeigen; `Some(..)` = fertig, `None` = erneut versuchen.
/// EN: Show the result; `Some(..)` = finished, `None` = try again.
fn show(ui: &Ui<'_>, m: &ManyTexts, outcome: Outcome, allowed: &mut bool) -> Option<CliResult> {
    let d = ui.d;
    match outcome {
        Outcome::Done {
            out,
            warn,
            done,
            signers,
        } if warn.is_empty() => {
            let signer = super::context_sign::signer_lines(ui.lang, &signers);
            ui.dlg
                .info(&format!("{}\n{}{signer}", m.ctx_done, summary(&out, &done)));
            Some(Ok(()))
        }
        Outcome::Done {
            out, warn, done, ..
        } => {
            let text = format!(
                "{}\n{}\n\n{}\n{warn}",
                m.ctx_done,
                summary(&out, &done),
                d.incomplete
            );
            ui.dlg.warning(&text);
            Some(Ok(()))
        }
        Outcome::Cancelled { started } => {
            if started {
                ui.dlg.info(m.ctx_cancelled);
            }
            Some(Err(cancelled()))
        }
        Outcome::Failed {
            code: c,
            msg,
            out,
            done,
        } => {
            if c == code::UNPROTECTED_TARGET && done.is_empty() && !*allowed {
                return confirm_unprotected(ui, msg, allowed);
            }
            let text = format!("{}\n\n{msg}\n\n{}", d.failed, summary(&out, &done));
            ui.dlg.error(&text);
            // DE: WEAK/USAGE entstehen vor der ersten Datei – Wiederholen erzeugt keine Doppel.
            // EN: WEAK/USAGE happen before the first file – retrying creates no duplicates.
            let retry = (c == code::WEAK || c == code::USAGE) && ui.dlg.question(d.retry);
            (!retry).then(|| Err(Failure::new(code::ERROR, "")))
        }
    }
}

fn repeat(ui: &Ui<'_>, m: &ManyTexts, mut step: impl FnMut() -> CliResult<Outcome>) -> CliResult {
    let _consent = ConsentScope::new();
    let mut allowed = false;
    for _ in 0..ATTEMPTS {
        if let Some(result) = show(ui, m, step()?, &mut allowed) {
            return result;
        }
    }
    Err(Failure::new(code::ERROR, ""))
}

/// DE: Zugangsargumente: 1 = Empfänger (bei Stufe hoch mit Rückfrage zu anonymen Empfängern),
/// 2 = Passphrase und Faktordatei (Format v2). EN: Access arguments: 1 = recipients (with level high
/// asking about anonymous recipients), 2 = passphrase and factor file (format v2).
fn access_args(ui: &Ui<'_>, mode: usize, near: &Path, private: bool) -> CliResult<Vec<String>> {
    match mode {
        1 => {
            let keep = || Ok(ui.dlg.question(super::anonymous::keep_question(ui.lang)));
            super::anonymous::to_args(&recipients(ui, near)?, private, keep)
        }
        2 => Ok(vec![FLAG.to_owned(), ui.ask_for(near, Ask::Factor)?]),
        _ => Ok(Vec::new()),
    }
}

fn encrypt(ui: &Ui<'_>, m: &ManyTexts, sources: &[PathBuf], refs: &[&str]) -> CliResult {
    let ways: Vec<&str> = m.ctx_ways.split('|').collect();
    let way = ui.dlg.choose(m.ctx_how, &ways).ok_or_else(cancelled)?;
    let mut cmd: Vec<String> = vec!["encrypt".into()];
    let each = way == 0;
    let targets: Vec<PathBuf> = if each {
        cmd.extend(["--each".into(), "--rename".into(), "--progress".into()]);
        sources
            .iter()
            .filter_map(|s| default_encrypted(s))
            .collect()
    } else {
        let name = ui
            .dlg
            .entry(m.ctx_name, &container_default(sources, m))
            .ok_or_else(cancelled)?;
        let target = container_target(&selection_dir(sources), &name)
            .ok_or_else(|| Failure::new(code::USAGE, m.ctx_bad_name))?;
        cmd.extend(["--out".into(), utf8(&target, ui.lang)?]);
        vec![target]
    };
    let modes: Vec<&str> = ui.s.ctx_modes.split('|').collect();
    let mode = ui.dlg.choose(ui.s.ctx_mode, &modes).ok_or_else(cancelled)?;
    // DE: Stufe „Privatsphäre hoch“ (#315): Reste über den Platzhalter aufräumen.
    // EN: Level "privacy high" (#315): clean leftovers via the placeholder.
    let private = ui.dlg.question(super::privacy::context_question(ui.lang));
    let targets = if private {
        cmd.extend(super::privacy::LEVEL_HIGH.map(String::from));
        super::privacy::any_random_targets(targets.iter().map(|t| super::privacy::dir_of(t)))
    } else {
        targets
    };
    cmd.extend(access_args(ui, mode, &sources[0], private)?);
    // DE: Optional als Absender signieren (#287). EN: Optionally sign as sender (#287).
    let sign = super::context_sign::ask(ui, &sources[0])?;
    cmd.extend(
        sign.as_ref()
            .map(super::context_sign::SignChoice::args)
            .unwrap_or_default(),
    );
    let args: Vec<&str> = cmd.iter().map(String::as_str).collect();
    run_encrypt(
        ui,
        m,
        (mode == 1, sign.is_some()),
        &args,
        refs,
        &targets,
        each,
    )
}

/// DE: Startet das Verschlüsseln je nach (Empfänger?, signiert?). EN: Starts encrypting depending on
/// (recipients?, signed?).
fn run_encrypt(
    ui: &Ui<'_>,
    m: &ManyTexts,
    kind: (bool, bool),
    args: &[&str],
    refs: &[&str],
    targets: &[PathBuf],
    each: bool,
) -> CliResult {
    match kind {
        (true, false) => {
            let all = [args, &["--"], refs].concat();
            repeat(ui, m, || ui.plain(&all, targets, each))
        }
        (true, true) => {
            let prompt = super::signing::texts(ui.lang).prompt;
            repeat(ui, m, || {
                ui.with_pass(prompt, false, args, refs, targets, each)
            })
        }
        (false, true) => repeat(ui, m, || {
            super::context_sign::two_passphrases(ui, args, refs, targets, each)
        }),
        (false, false) => repeat(ui, m, || {
            ui.with_pass(ui.d.new_pass, true, args, refs, targets, each)
        }),
    }
}

/// DE: Empfänger in Fenstern: je Fingerabdruck bestätigen, dann „weiteren hinzufügen?“ (#47).
/// EN: Recipients in windows: confirm each fingerprint, then "add another?" (#47).
pub(super) fn recipients(ui: &Ui<'_>, near: &Path) -> CliResult<Vec<String>> {
    let more = recipients_ui::texts(ui.lang).more;
    let first = ui.recipient(near)?;
    recipients_ui::collect(first, || {
        if ui.dlg.question(more) {
            ui.recipient(near).map(Some)
        } else {
            Ok(None)
        }
    })
}

fn decrypt(ui: &Ui<'_>, m: &ManyTexts, sources: &[PathBuf], refs: &[&str]) -> CliResult {
    if !all_pqkf(sources) {
        return Err(Failure::new(code::USAGE, ui.s.ctx_not_pqkf));
    }
    // DE: Die erste Datei bestimmt, wonach gefragt wird. EN: The first file decides what is asked.
    let extra = for_decrypt(&sources[0], ui.lang, |what| ui.ask_for(&sources[0], what))?;
    // DE: Bei zufälligen Namen heißen Reste nach der Quelle (#315). EN: For random names leftovers
    //     are named after the source (#315).
    let targets: Vec<PathBuf> = sources
        .iter()
        .filter_map(|s| super::privacy::cleanup_target(s))
        .collect();
    let mut cmd = vec!["decrypt", "--rename", "--progress"];
    cmd.extend(extra.refs());
    let prompt = ui.pass_prompt(&extra);
    repeat(ui, m, || {
        ui.with_pass(prompt, false, &cmd, refs, &targets, true)
    })
}

/// DE: Einstieg für mehrere Quellen. EN: Entry point for several sources.
pub(super) fn run(ui: &Ui<'_>, action: &str, sources: &[PathBuf], paths: &[String]) -> CliResult {
    let m = many_texts(ui.lang);
    let refs: Vec<&str> = paths.iter().map(String::as_str).collect();
    if action == "decrypt" {
        decrypt(ui, m, sources, &refs)
    } else {
        encrypt(ui, m, sources, &refs)
    }
}
