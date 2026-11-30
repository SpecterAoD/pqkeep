//! DE: Kindprozesse des Fenster-Ablaufs: starten (ohne Konsolenfenster), mit Fortschrittsfenster
//! warten, Abbrechen ermöglichen. Ausgaben werden in eigenen Threads gelesen (keine volle Pipe).
//! Nach einem Abbruch werden **nur eigene** Temporärdateien entfernt: Der Kindprozess bekommt eine
//! zufällige Kennung (`--temp-tag`), die die Bibliothek in jeden Temporärnamen schreibt
//! (`.<ziel>.tmp-<kennung><16 Hex>`, auch für freie Namen `ziel (n)`); fertige Ziele bleiben.
//! EN: Child processes of the window flow: start (without console window), wait with a progress
//! window, allow cancelling. Output is read in own threads (no full pipe). After cancelling, **only
//! own** temporary files are removed: the child gets a random tag (`--temp-tag`) that the library
//! writes into every temporary name (`.<target>.tmp-<tag><16 hex>`, also for free names
//! `target (n)`); finished targets stay.

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::mpsc::{self, Sender};
use std::thread;
use std::time::Duration;

use pqkeep::security::Lang;

use super::child_reader::{Pipe, Reader};
use super::child_worker::{Worker, capture};
use super::dialog::Dialog;
use super::io::{CliResult, Failure, code};
use super::owned_child::{OwnedChild, WaitStatus};

pub(super) fn password_wait(
    helper: &mut OwnedChild,
    receiver: &mut OwnedChild,
    lang: Lang,
) -> CliResult<WaitStatus> {
    helper
        .wait_with_peer(receiver, OwnedChild::INPUT_LIMIT)
        .map_err(|error| Failure::from_error(&error.into(), lang))
}

/// DE: Ergebnis eines Kindprozesses. EN: Result of a child process.
pub(super) enum Outcome {
    /// DE: Erfolg mit Ausgabe und Warnungen (z. B. übersprungene Einträge).
    /// EN: Success with output and warnings (e.g. skipped entries).
    /// `done`: DE: fertige Ziele (Dateinamen, nur mit `--progress`). EN: finished targets.
    /// `signers`: DE: geprüfte Absender (Schlüssel-ID hex) aus `@@signer`. EN: verified senders.
    Done {
        out: String,
        warn: String,
        done: Vec<String>,
        signers: Vec<String>,
    },
    /// DE: Abgebrochen; `started` = Arbeit lief schon (Fortschrittsfenster).
    /// EN: Cancelled; `started` = work was already running (progress window).
    Cancelled { started: bool },
    /// DE: Fehler mit Exit-Code und Meldung. EN: Failure with exit code and message.
    Failed {
        code: u8,
        msg: String,
        out: String,
        done: Vec<String>,
    },
}

/// DE: Neue Kennung (16 Hex) für die Temporärnamen eines Kindprozesses.
/// EN: New tag (16 hex) for a child's temporary names.
pub(super) fn new_tag(lang: Lang) -> CliResult<String> {
    pqkeep::crypto::rng::array::<8>()
        .map(|b| pqkeep::envelope::hex_encode(&b))
        .map_err(|e| Failure::from_error(&e, lang))
}

/// DE: `args` mit `--temp-tag <tag>` direkt nach dem Befehl. EN: `args` with `--temp-tag <tag>` after the command.
pub(super) fn with_tag<'a>(args: &[&'a str], tag: &'a str) -> Vec<&'a str> {
    let mut out = Vec::with_capacity(args.len() + 2);
    out.extend(args.first());
    out.extend(["--temp-tag", tag]);
    out.extend(args.iter().skip(1));
    out
}

/// DE: Startet `pqkeep --lang <x> <args…>`. EN: Starts `pqkeep --lang <x> <args…>`.
pub(super) fn spawn(lang: Lang, args: &[&str], stdin: Stdio) -> CliResult<OwnedChild> {
    let fail = |e: std::io::Error| Failure::from_error(&e.into(), lang);
    let exe = std::env::current_exe().map_err(fail)?;
    let code = if lang == Lang::De { "de" } else { "en" };
    let mut cmd = Command::new(exe);
    super::dialog::no_console_window(&mut cmd);
    super::notices::mark_dialog_child(&mut cmd);
    cmd.args(["--lang", code])
        .args(args)
        .stdin(stdin)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map(OwnedChild::new)
        .map_err(fail)
}

/// DE: Normale Ausgabe, fertige Ziele, geprüfte Absender. EN: Normal output, finished targets,
/// verified senders.
type Lines = (String, Vec<String>, Vec<String>);

/// DE: `@@signer <64 Hex>` – nur exakt dieses Format (#287). EN: Only exactly this format.
fn signer_id(rest: &str) -> Option<String> {
    (rest.len() == 64
        && rest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
    .then(|| rest.to_owned())
}

/// DE: Liest stdout zeilenweise: `@@progress i n` → Kanal, `@@done name` → Liste, Rest → Text.
/// EN: Reads stdout line by line: `@@progress i n` → channel, `@@done name` → list, rest → text.
fn lines(pipe: Option<impl Pipe>, tx: Sender<(u32, u32)>) -> std::io::Result<Worker<Lines>> {
    Worker::spawn(move |control| {
        let (mut text, mut done, mut signers) = (Vec::new(), Vec::new(), Vec::new());
        let Some(pipe) = pipe else {
            return Ok((String::new(), done, signers));
        };
        let pipe = Reader::new(pipe, control);
        for line in BufReader::new(pipe).lines() {
            let line = line?;
            if let Some(rest) = line.strip_prefix("@@progress ") {
                let mut nums = rest.split(' ').filter_map(|x| x.parse().ok());
                if let (Some(i), Some(n)) = (nums.next(), nums.next()) {
                    let _ = tx.send((i, n));
                }
            } else if let Some(name) = line.strip_prefix("@@done ") {
                done.push(name.to_owned());
            } else if let Some(rest) = line.strip_prefix("@@signer ") {
                signers.extend(signer_id(rest));
            } else {
                text.push(line);
            }
        }
        Ok((text.join("\n").trim().to_owned(), done, signers))
    })
}

fn outcome(status: ExitStatus, (out, done, signers): Lines, warn: String) -> Outcome {
    if status.success() {
        Outcome::Done {
            out,
            warn,
            done,
            signers,
        }
    } else {
        let code = status
            .code()
            .and_then(|c| u8::try_from(c).ok())
            .unwrap_or(code::ERROR);
        Outcome::Failed {
            code,
            msg: warn,
            out,
            done,
        }
    }
}

/// DE: Text des Fortschritts: `working`, mit `step` (z. B. „Datei {i} von {n}“) als Balken.
/// EN: Progress texts: `working`, with `step` (e.g. "File {i} of {n}") as a bar.
pub(super) struct Watch<'a> {
    pub working: &'a str,
    pub step: Option<&'a str>,
}

/// DE: Wartet mit abbrechbarem Fortschrittsfenster. EN: Waits with a cancelable progress window.
pub(super) fn finish(
    dlg: &Dialog,
    watch: &Watch<'_>,
    lang: Lang,
    mut child: OwnedChild,
    targets: &[PathBuf],
    tag: Option<&str>,
) -> CliResult<Outcome> {
    let fail = |e: std::io::Error| Failure::from_error(&e.into(), lang);
    let (tx, rx) = mpsc::channel();
    let out = lines(child.stdout.take(), tx).map_err(fail)?;
    let err = capture(child.stderr.take()).map_err(fail)?;
    let mut progress = dlg.progress(watch.working, true, watch.step.is_some());
    let status = loop {
        if let Some(status) = child.try_wait().map_err(fail)? {
            break status;
        }
        if progress.closed() {
            let _ = child.kill();
            let _ = child.wait();
            drop((out, err));
            if let Some(tag) = tag {
                clean_temps(targets, tag);
            }
            return Ok(Outcome::Cancelled { started: true });
        }
        while let Ok((i, n)) = rx.try_recv() {
            if let Some(step) = watch.step {
                let text = step
                    .replace("{i}", &i.to_string())
                    .replace("{n}", &n.to_string());
                let percent = (u64::from(i.saturating_sub(1)) * 100 / u64::from(n.max(1))).min(99);
                progress.step(u8::try_from(percent).unwrap_or(99), &text);
            }
        }
        thread::sleep(Duration::from_millis(100));
    };
    drop(progress);
    let warn = err.finish().map_err(fail)?.trim().to_owned();
    let counts = out.finish().map_err(fail)?;
    if status.success() {
        super::temps::ask_dialog(dlg, lang, targets);
    }
    Ok(outcome(status, counts, warn))
}

/// DE: Ist `name` eine Temporärausgabe mit Kennung `tag` für `base` oder einen freien Namen davon?
/// EN: Is `name` a temporary output with tag `tag` for `base` or a free name of it?
pub(super) fn own_temp(name: &str, base: &str, tag: &str) -> bool {
    let Some(rest) = name.strip_prefix('.') else {
        return false;
    };
    let Some((middle, hex)) = rest.rsplit_once(".tmp-") else {
        return false;
    };
    let random = hex.strip_prefix(tag).filter(|_| !tag.is_empty());
    let hex_ok = random.is_some_and(|r| {
        r.len() == 16
            && r.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    });
    if !hex_ok {
        return false;
    }
    if middle == base {
        return true;
    }
    // DE: Platzhalter für zufällige Namen (#315). EN: Placeholder for random names (#315).
    if base == super::privacy::ANY_RANDOM {
        return pqkeep::files::is_random_name(middle);
    }
    (2..100).any(|n| middle == super::files_cmd::numbered(base, n))
}

/// DE: Entfernt eigene Temporärausgaben neben den Zielen. EN: Removes own temporary output next to targets.
pub(super) fn clean_temps(targets: &[PathBuf], tag: &str) {
    for target in targets {
        let (Some(dir), Some(base)) =
            (target.parent(), target.file_name().and_then(|n| n.to_str()))
        else {
            continue;
        };
        let Ok(list) = std::fs::read_dir(dir) else {
            continue;
        };
        for entry in list.flatten() {
            let name = entry.file_name();
            if name.to_str().is_some_and(|n| own_temp(n, base, tag)) {
                remove(&entry.path());
            }
        }
    }
}

fn remove(path: &Path) {
    let is_dir = std::fs::symlink_metadata(path).is_ok_and(|m| m.is_dir());
    let _ = if is_dir {
        std::fs::remove_dir_all(path)
    } else {
        std::fs::remove_file(path)
    };
}

#[cfg(test)]
#[path = "context_child_tests.rs"]
mod context_child_tests;
