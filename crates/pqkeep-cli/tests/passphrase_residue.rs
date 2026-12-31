//! The steps of normalisation and strength check hold a passphrase as UTF-32 too, decomposed, composed, in lower case and
//! with letters for digits. None of these forms is found afterwards (#636). Control: a copy of each.

// Tests may use unwrap/expect.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "../../secretrun/tests/common/mod.rs"]
mod common;

use std::path::Path;

use common::child;
use common::derived::Form;
use common::key_search::deep;
use pqkeep_cli::crypto::rng;
use pqkeep_cli::passphrase::Passphrase;
use pqkeep_cli::security::assess;

const TEST: &str = "no_form_of_a_passphrase_is_found_after_the_check";
/// Four characters as UTF-32.
const PIECE: usize = 16;
/// Typed, decomposed, composed, lower case, with letters for digits. The steps are written out, not calculated.
const CHARS: [[&str; 5]; 16] = [
    ["Ａ", "A", "A", "a", "a"],
    ["Ｋ", "K", "K", "k", "k"],
    ["Ｗ", "W", "W", "w", "w"],
    ["ｑ", "q", "q", "q", "q"],
    ["Ä", "A\u{308}", "Ä", "ä", "ä"],
    ["Ö", "O\u{308}", "Ö", "ö", "ö"],
    ["É", "E\u{301}", "É", "é", "é"],
    ["ñ", "n\u{303}", "ñ", "ñ", "ñ"],
    ["ﬁ", "fi", "fi", "fi", "fi"],
    ["²", "2", "2", "2", "2"],
    ["３", "3", "3", "3", "e"],
    ["４", "4", "4", "4", "a"],
    ["７", "7", "7", "7", "t"],
    ["８", "8", "8", "8", "b"],
    ["＄", "$", "$", "$", "s"],
    ["＃", "#", "#", "#", "#"],
];

fn child(case: &str) {
    let (kind, dir) = child::kind_and_dir(case);
    deep(16, || {
        if kind == "control" {
            return child::leave_copies();
        }
        let typed = child::read_secret(&dir.join("pass"));
        let typed = std::str::from_utf8(typed.expose()).unwrap();
        assess(&Passphrase::new(typed).unwrap()).unwrap();
    });
    child::report();
}

/// Writes a random passphrase; returns its forms.
fn fixture(dir: &Path) -> Vec<Form> {
    let random = rng::array::<64>().unwrap();
    let step = |at: usize| -> String {
        let chars = random.iter().map(|r| CHARS[usize::from(r % 16)][at]);
        chars.collect()
    };
    let [typed, decomposed, composed, lower, letters] = std::array::from_fn(step);
    std::fs::write(dir.join("pass"), &typed).unwrap();
    let passphrase = Passphrase::new(&typed).unwrap();
    assert!(passphrase.expose_str() == composed, "other normalised form");
    let utf8 = |name, text: &str| Form::new(name, false, &[text], PIECE);
    let utf32 = |name, text: &str| {
        let bytes: Vec<u8> = text
            .chars()
            .flat_map(|c| u32::from(c).to_le_bytes())
            .collect();
        Form::new(name, false, &[bytes], PIECE)
    };
    vec![
        utf8("typed, UTF-8", &typed),
        utf32("typed, UTF-32", &typed),
        utf32("decomposed, UTF-32", &decomposed),
        utf8("normalised, UTF-8", &composed),
        utf32("normalised, UTF-32", &composed),
        utf8("lower case, UTF-8", &lower),
        utf32("lower case, UTF-32", &lower),
        utf32("letters for digits, UTF-32", &letters),
    ]
}

#[test]
fn no_form_of_a_passphrase_is_found_after_the_check() {
    if let Some(case) = child::case() {
        return child(&case);
    }
    let dir = tempfile::tempdir().unwrap();
    let forms = fixture(dir.path());
    let case = |kind| format!("{kind} {}", dir.path().display());
    child::assert_all_found(TEST, &case("control"), &forms);
    child::assert_nothing_left(TEST, &case("check"), &forms);
}
