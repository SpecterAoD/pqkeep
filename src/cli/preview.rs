//! Notice for preview builds (`docs/en/development/RELEASE.md`). It appears on stderr and only when
//! stderr is a terminal (scripts and `--json` stay untouched).

use std::io::IsTerminal;

use pqkeep::build_info;

use super::text::Texts;

/// DE: Soll der Hinweis erscheinen? EN: Should the notice appear?
pub fn wanted(preview: bool, terminal: bool) -> bool {
    preview && terminal
}

/// DE: Zeigt den Hinweis, falls nötig. EN: Shows the notice if needed.
pub fn show(t: &Texts) {
    if wanted(build_info::is_preview(), std::io::stderr().is_terminal()) {
        eprintln!("{}", t.msg_preview_banner);
    }
}

#[cfg(test)]
#[path = "preview_tests.rs"]
mod preview_tests;
