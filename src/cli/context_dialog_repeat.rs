//! DE: Fenster-Wiederholung mit bewusster Freigabe ungeschützter Ziele (#412).
//! EN: Dialog retry with explicit consent for unprotected targets (#412).

use std::path::Path;

use super::super::context_child::{ConsentScope, Outcome, set_unprotected_target};
use super::super::io::{CliResult, Failure, code};
use super::Ui;

/// DE: Höchstzahl an Versuchen. EN: Maximum number of attempts.
const ATTEMPTS: usize = 3;

impl Ui<'_> {
    /// DE: Wiederholt `step` nach Fehlern auf Wunsch. EN: Repeats `step` after errors on request.
    pub(in crate::cli) fn repeat(
        &self,
        out: &str,
        mut step: impl FnMut() -> CliResult<Outcome>,
    ) -> CliResult {
        // DE: Pfad maskiert anzeigen – ein Zeilenumbruch täuscht sonst weitere Zeilen vor.
        // EN: Escape the path; a newline must not fake additional output lines.
        let out = &super::super::files_cmd::shown(Path::new(out));
        let _consent = ConsentScope::new();
        let mut allowed = false;
        for _ in 0..ATTEMPTS {
            match step()? {
                Outcome::Done { warn, signers, .. } if warn.is_empty() => {
                    let signer = super::super::context_sign::signer_lines(self.lang, &signers);
                    self.dlg.info(&format!("{}\n{out}{signer}", self.d.done));
                    return Ok(());
                }
                // DE: Ein unvollständiges Archiv ist kein voller Erfolg.
                // EN: An incomplete archive is not a full success.
                Outcome::Done { warn, .. } => {
                    let d = self.d;
                    let text = format!("{}\n{out}\n\n{}\n{warn}", d.done, d.incomplete);
                    self.dlg.warning(&text);
                    return Ok(());
                }
                Outcome::Cancelled { .. } => return Err(super::cancelled()),
                Outcome::Failed { code: c, msg, .. } if c == code::UNPROTECTED_TARGET => {
                    if allowed {
                        return Err(Failure::new(code::UNPROTECTED_TARGET, msg));
                    }
                    let warning = super::super::unprotected_target::warning(self.lang);
                    if self.dlg.question_no(warning) {
                        set_unprotected_target(true);
                        allowed = true;
                        continue;
                    }
                    return Err(Failure::new(code::UNPROTECTED_TARGET, msg));
                }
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
}
