//! DE: `pqkeep context --dialog`: derselbe Ablauf wie im Terminal, aber mit kleinen Fenstern.
//! Ver- und Entschlüsseln laufen als Kindprozess mit voller Sandbox. Die Passphrase fließt per
//! Pipe vom Passwortfenster direkt in dessen stdin – dieser Prozess sieht sie nie. Mehrere Dateien:
//! `context_dialog_many.rs`.
//! EN: `pqkeep context --dialog`: the same flow as in the terminal, but with small windows.
//! Encryption and decryption run as a child process with the full sandbox. The passphrase flows
//! through a pipe from the password window straight into its stdin – this process never sees it.
//! Several files: `context_dialog_many.rs`.

use std::path::{Path, PathBuf};
use std::process::Stdio;

use pqkeep::files;
use pqkeep::security::Lang;

use super::context::utf8;
use super::context_child::{Outcome, Watch, finish, new_tag, password_wait, spawn, with_tag};
use super::context_sign::{SignChoice, two_passphrases};
use super::dialog::Dialog;
use super::dialog_text::{DialogTexts, dialog_texts};
use super::factor_cmd::FLAG;
use super::factor_ui::{Ask, Extra, for_decrypt, ui_texts};
use super::integrate_text::{IntegrateTexts, integrate_texts};
use super::io::{CliResult, Failure, code};

/// DE: Höchstzahl an Versuchen (z. B. bei zu schwacher Passphrase). EN: Maximum number of attempts.
const ATTEMPTS: usize = 3;

pub(super) struct Ui<'a> {
    pub dlg: Dialog,
    pub d: &'a DialogTexts,
    pub s: &'a IntegrateTexts,
    pub lang: Lang,
}

pub(super) fn cancelled() -> Failure {
    Failure::new(code::USAGE, "")
}

impl Ui<'_> {
    /// DE: Kindprozess ohne Passphrase. EN: Child without passphrase.
    /// DE: Fortschrittstexte; `step` = Schritte je Datei. EN: Progress texts; `step` = steps per file.
    pub(super) fn watch(&self, step: bool) -> Watch<'_> {
        Watch {
            working: self.d.working,
            step: step.then_some(self.d.step),
        }
    }

    /// DE: Kindprozess ohne Passphrase; `step` = Fortschritt je Datei (`--progress`).
    /// EN: Child without passphrase; `step` = progress per file (`--progress`).
    pub(super) fn plain(
        &self,
        args: &[&str],
        targets: &[PathBuf],
        step: bool,
    ) -> CliResult<Outcome> {
        let tag = new_tag(self.lang)?;
        let child = spawn(self.lang, &with_tag(args, &tag), Stdio::null())?;
        finish(
            &self.dlg,
            &self.watch(step),
            self.lang,
            child,
            targets,
            Some(&tag),
        )
    }

    /// DE: Passwortfenster → Pipe → Kindprozess (`--passphrase-stdin`, ggf. `--confirm-stdin`);
    /// `cmd` endet vor `--`, danach folgen `paths`.
    /// EN: Password window → pipe → child process (`--passphrase-stdin`, maybe `--confirm-stdin`);
    /// `cmd` ends before `--`, followed by `paths`.
    pub(super) fn with_pass(
        &self,
        prompt: &str,
        new: bool,
        cmd: &[&str],
        paths: &[&str],
        targets: &[PathBuf],
        step: bool,
    ) -> CliResult<Outcome> {
        let confirm = new.then_some((self.d.first, self.d.second));
        let no_tool = || Failure::new(code::ERROR, self.d.no_tool);
        let tag = new_tag(self.lang)?;
        let (mut tool, two_lines) = self.dlg.password(prompt, confirm).ok_or_else(no_tool)?;
        let pipe = tool.stdout.take().ok_or_else(no_tool)?;
        let mut args = with_tag(cmd, &tag);
        args.push("--passphrase-stdin");
        if two_lines {
            args.push("--confirm-stdin");
        }
        args.push("--");
        args.extend_from_slice(paths);
        let mut child = spawn(self.lang, &args, Stdio::from(pipe))?;
        let waited = password_wait(&mut tool, &mut child, self.lang)?;
        drop(tool);
        if waited == super::owned_child::WaitStatus::Failed {
            return Ok(Outcome::Cancelled { started: false });
        }
        finish(
            &self.dlg,
            &self.watch(step),
            self.lang,
            child,
            targets,
            Some(&tag),
        )
    }

    /// DE: Wiederholt `step` nach Fehlern auf Wunsch. EN: Repeats `step` after errors on request.
    pub(super) fn repeat(
        &self,
        out: &str,
        mut step: impl FnMut() -> CliResult<Outcome>,
    ) -> CliResult {
        // DE: Pfad maskiert anzeigen – ein Zeilenumbruch im Namen täuscht sonst eigene Zeilen vor.
        // EN: Show the path escaped – a newline in the name would otherwise fake own lines.
        let out = &super::files_cmd::shown(Path::new(out));
        for _ in 0..ATTEMPTS {
            match step()? {
                Outcome::Done { warn, signers, .. } if warn.is_empty() => {
                    // DE: Geprüften Absender nennen (#287). EN: Name the verified sender (#287).
                    let signer = super::context_sign::signer_lines(self.lang, &signers);
                    self.dlg.info(&format!("{}\n{out}{signer}", self.d.done));
                    return Ok(());
                }
                // DE: Ein unvollständiges Archiv darf nicht wie ein voller Erfolg aussehen.
                // EN: An incomplete archive must not look like a full success.
                Outcome::Done { warn, .. } => {
                    let d = self.d;
                    let text = format!("{}\n{out}\n\n{}\n{warn}", d.done, d.incomplete);
                    self.dlg.warning(&text);
                    return Ok(());
                }
                Outcome::Cancelled { .. } => return Err(cancelled()),
                Outcome::Failed { msg, .. } => {
                    self.dlg.error(&format!("{}\n\n{msg}", self.d.failed));
                    if !self.dlg.question(self.d.retry) {
                        break;
                    }
                }
            }
        }
        Err(Failure::new(code::ERROR, ""))
    }

    pub(super) fn pick(
        &self,
        prompt: &str,
        near: &Path,
        pattern: &str,
        label: &str,
    ) -> CliResult<String> {
        let start = near.parent().unwrap_or(Path::new("/"));
        let file = self.dlg.open_file(prompt, start, pattern, label);
        utf8(&file.ok_or_else(cancelled)?, self.lang)
    }

    /// DE: Schlüsseldatei bzw. Faktordatei wählen. EN: Pick the key file or the factor file.
    pub(super) fn ask_for(&self, near: &Path, what: Ask) -> CliResult<String> {
        let (d, f) = (self.d, ui_texts(self.lang));
        match what {
            Ask::Key => self.pick(d.pick_key, near, "*.json", d.filter_key),
            Ask::Factor => self.pick(f.pick, near, "*", f.filter),
        }
    }

    /// DE: Text des Passwortfensters beim Entschlüsseln. EN: Password window text for decrypting.
    pub(super) fn pass_prompt(&self, extra: &Extra) -> &str {
        if extra.key {
            self.d.key_pass
        } else {
            self.d.pass
        }
    }

    /// DE: Empfänger wählen, Fingerabdruck zeigen und bestätigen lassen.
    /// EN: Pick a recipient, show the fingerprint and ask for confirmation.
    pub(super) fn recipient(&self, near: &Path) -> CliResult<String> {
        let d = self.d;
        let public = self.pick(d.pick_pub, near, "*.pub.json", d.filter_pub)?;
        let info = finish(
            &self.dlg,
            &self.watch(false),
            self.lang,
            spawn(self.lang, &["inspect", "--", &public], Stdio::null())?,
            &[],
            None,
        )?;
        let shown = match info {
            Outcome::Done { out, .. } => out,
            Outcome::Cancelled { .. } => return Err(cancelled()),
            Outcome::Failed { msg, .. } => {
                self.dlg.error(&format!("{}\n\n{msg}", d.failed));
                return Err(Failure::new(code::ERROR, ""));
            }
        };
        if !self
            .dlg
            .question(&format!("{shown}\n{}", self.s.ctx_confirm))
        {
            return Err(cancelled());
        }
        Ok(public)
    }

    fn encrypt(&self, path: &str) -> CliResult {
        let modes: Vec<&str> = self.s.ctx_modes.split('|').collect();
        let mode = self
            .dlg
            .choose(self.s.ctx_mode, &modes)
            .ok_or_else(cancelled)?;
        let private = self
            .dlg
            .question(super::privacy::context_question(self.lang));
        let (out, level) = super::privacy::context_encrypt_target(private, path, self.lang)?;
        let targets = [PathBuf::from(&out)];
        // DE: Auswahl 2 = Passphrase und Faktordatei (Format v2). EN: Choice 2 = with factor file.
        if mode != 1 {
            let factor = (mode == 2)
                .then(|| self.ask_for(Path::new(path), Ask::Factor))
                .transpose()?;
            let sign = super::context_sign::ask(self, Path::new(path))?;
            let sign_args = sign.as_ref().map(SignChoice::args).unwrap_or_default();
            let mut cmd = vec!["encrypt", "--out", &out];
            cmd.extend(level);
            if let Some(f) = &factor {
                cmd.extend([FLAG, f.as_str()]);
            }
            cmd.extend(sign_args.iter().map(String::as_str));
            if sign.is_some() {
                return self.repeat(&out, || {
                    two_passphrases(self, &cmd, &[path], &targets, false)
                });
            }
            let new_pass = self.d.new_pass;
            return self.repeat(&out, || {
                self.with_pass(new_pass, true, &cmd, &[path], &targets, false)
            });
        }
        super::context_sign::for_recipients(self, path, (&out, level), &targets)
    }

    fn decrypt(&self, source: &Path, path: &str) -> CliResult {
        if source.extension().and_then(|e| e.to_str()) != Some(files::EXTENSION) {
            return Err(Failure::new(code::USAGE, self.s.ctx_not_pqkf));
        }
        let extra = for_decrypt(source, self.lang, |what| self.ask_for(source, what))?;
        let (out, restore) = super::privacy::context_out(source, path, self.lang)?;
        let targets = [PathBuf::from(&out)];
        let mut cmd = vec!["decrypt"];
        cmd.extend(restore.unwrap_or(["--out", out.as_str()]));
        cmd.extend(extra.refs());
        let prompt = self.pass_prompt(&extra);
        self.repeat(&out, || {
            self.with_pass(prompt, false, &cmd, &[path], &targets, false)
        })
    }
}

/// DE: Einstieg für `context --dialog` (eine oder mehrere Quellen; `auto` = Entschlüsseln, wenn
/// alle `.pqkf` sind).
/// EN: Entry point for `context --dialog` (one or more sources; `auto` = decrypt if all are `.pqkf`).
pub fn run(lang: Lang, action: &str, sources: &[PathBuf]) -> CliResult {
    let d = dialog_texts(lang);
    // DE: Ohne Fenster eigener Exit-Code; unter Windows öffnet `pqkeepw.exe` dann eine Konsole.
    //     Es hat selbst keine Standardkanäle, die neue Konsole bekommt daher eigene.
    // EN: Without windows a dedicated exit code; on Windows `pqkeepw.exe` then opens a console.
    //     It has no standard handles itself, so the new console gets its own.
    let Some(dlg) = Dialog::detect(d.title, d.cancel) else {
        return Err(Failure::new(code::NO_WINDOWS, d.no_tool));
    };
    let ui = Ui {
        dlg,
        d,
        s: integrate_texts(lang),
        lang,
    };
    let action = super::context_many::resolve_action(action, sources);
    let checked = super::context_many::limit(sources, lang)
        .and_then(|()| super::context_many::checked(sources, lang));
    let result = checked.and_then(|paths| {
        if paths.len() > 1 {
            super::context_dialog_many::run(&ui, action, sources, &paths)
        } else if action == "decrypt" {
            ui.decrypt(&sources[0], &paths[0])
        } else {
            ui.encrypt(&paths[0])
        }
    });
    if let Err(f) = &result
        && !f.message.is_empty()
    {
        ui.dlg.error(&f.message);
    }
    // DE: Meldung wurde im Fenster gezeigt; nur den Exit-Code weiterreichen.
    // EN: Message was shown in a window; only pass on the exit code.
    result.map_err(|f| Failure::new(f.code, ""))
}
