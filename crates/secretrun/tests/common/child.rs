//! Searches a process of its own: the parent calculates the patterns and hands them over inverted, so that the child
//! holds only what the examined code leaves behind. One child per case, because memory is process-wide.

// Not every test program uses everything.
#![allow(dead_code, clippy::unwrap_used, clippy::panic)]

use std::io::Read;
use std::path::Path;

use super::derived::Form;
use super::residue::scan;

const CASE: &str = "SECRETRUN_DERIVED_CASE";
const PATTERNS: &str = "SECRETRUN_DERIVED_PATTERNS";
const HITS: &str = "hits=";

/// The case if this process is a child.
pub fn case() -> Option<String> {
    std::env::var(CASE).ok()
}

/// The parts of a case `kind directory`.
pub fn kind_and_dir(case: &str) -> (&str, &Path) {
    let (kind, dir) = case.split_once(' ').unwrap();
    (kind, Path::new(dir))
}

/// Reads a secret file straight into secret memory, so that the test leaves no copy of its own.
pub fn read_secret(path: &Path) -> secretrun::SecretBytes {
    let mut file = std::fs::File::open(path).unwrap();
    let len = usize::try_from(file.metadata().unwrap().len()).unwrap();
    let mut secret = secretrun::SecretBytes::zeroed(len).unwrap();
    file.read_exact(secret.expose_mut()).unwrap();
    secret
}

/// The inverted patterns of a child.
fn patterns() -> Vec<Vec<u8>> {
    let text = std::env::var(PATTERNS).unwrap();
    text.split(',')
        .map(|hex| {
            let (pairs, _) = hex.as_bytes().as_chunks::<2>();
            let pairs = pairs.iter().map(|p| std::str::from_utf8(p).unwrap());
            pairs.map(|p| u8::from_str_radix(p, 16).unwrap()).collect()
        })
        .collect()
}

/// Leaves inverted patterns behind as plain copies on the heap: the control that the search finds each of them.
pub fn leave_copies() {
    for pattern in patterns() {
        std::mem::forget(std::hint::black_box(super::residue::inverted(&pattern)));
    }
}

/// Searches the whole process and tells the parent the hits of every pattern, in locked memory too: nothing may be left.
pub fn report() {
    let patterns = patterns();
    let patterns: Vec<&[u8]> = patterns.iter().map(Vec::as_slice).collect();
    let hits = scan(&patterns);
    let counts: Vec<String> = hits
        .iter()
        .map(|found| (found.open + found.locked + found.stack).to_string())
        .collect();
    println!("{HITS}{}.", counts.join(" "));
}

/// Runs `test` of this program again as `case`; returns the hits per form and pattern.
pub fn hits(test: &str, case: &str, forms: &[Form]) -> Vec<Vec<usize>> {
    let hex = |part: &Vec<u8>| -> String {
        let digits = part.iter().flat_map(|b| [b >> 4, b & 15]);
        digits
            .map(|d| char::from_digit(d.into(), 16).unwrap())
            .collect()
    };
    let patterns: Vec<String> = forms.iter().flat_map(|f| &f.parts).map(hex).collect();
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "--nocapture", "--test-threads=1", test])
        .env(CASE, case)
        .env(PATTERNS, patterns.join(","))
        .output()
        .unwrap();
    let printed = String::from_utf8_lossy(&out.stdout);
    let counts = printed
        .split_once(HITS)
        .and_then(|(_, rest)| rest.split_once('.'))
        .filter(|_| out.status.success());
    let counts = counts.unwrap_or_else(|| panic!("{test}, {case}: no measurement: {out:?}"));
    let mut counts = counts.0.split(' ').map(|count| count.parse().unwrap());
    let hits: Vec<Vec<usize>> = forms
        .iter()
        .map(|form| counts.by_ref().take(form.parts.len()).collect())
        .collect();
    assert!(
        counts.next().is_none()
            && hits
                .iter()
                .zip(forms)
                .all(|(h, f)| h.len() == f.parts.len()),
        "{test}, {case}: other number of patterns"
    );
    hits
}

/// Fails if `case` left any pattern behind; names every form concerned.
pub fn assert_nothing_left(test: &str, case: &str, forms: &[Form]) {
    let hits = hits(test, case, forms);
    let left: Vec<String> = forms
        .iter()
        .zip(&hits)
        .filter(|(_, hits)| hits.iter().any(|n| *n > 0))
        .map(|(form, hits)| format!("{}: {hits:?}", form.name))
        .collect();
    assert!(left.is_empty(), "{test}, {case}: left behind: {left:?}");
}

/// Fails unless the search finds a copy of every pattern in the control `case`.
pub fn assert_all_found(test: &str, case: &str, forms: &[Form]) {
    let hits = hits(test, case, forms);
    for (form, hits) in forms.iter().zip(&hits) {
        assert!(
            !hits.is_empty() && hits.iter().all(|n| *n > 0),
            "{test}, {case}: control does not find {}: {hits:?}",
            form.name
        );
    }
}
