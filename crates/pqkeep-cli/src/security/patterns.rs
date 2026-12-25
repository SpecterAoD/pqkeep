//! Detection of weak patterns: repetitions, sequences, keyboard rows and
//! blocklisted words (also in leetspeak). Matched characters are marked and do
//! not count towards the entropy estimate.

use crate::Result;
use secretrun::SecretWorkspace;

#[cfg(test)]
#[path = "patterns_tests.rs"]
mod tests;

use super::Reason;
use super::blocklist::{BLOCKLIST, KEYBOARD_ROWS};

/// Minimum length of a pattern.
pub(super) const MIN_RUN: usize = 4;

/// Patterns found.
pub(super) struct Found {
    /// Per character: part of a pattern?
    pub marked: SecretWorkspace<bool>,
    /// Reasons in fixed order.
    pub reasons: Vec<Reason>,
}

/// Lowercase (first char of `to_lowercase`, so that indices line up).
pub(super) fn lower(c: char) -> char {
    c.to_lowercase().next().unwrap_or(c)
}

/// Undo leetspeak.
fn unleet(c: char) -> char {
    match c {
        '0' => 'o',
        '1' | '!' | '|' => 'i',
        '3' => 'e',
        '4' | '@' => 'a',
        '5' | '$' => 's',
        '7' => 't',
        '8' => 'b',
        '9' => 'g',
        other => other,
    }
}

/// Searches all patterns.
pub(super) fn find(chars: &[char]) -> Result<Found> {
    // Derived copies of the passphrase – zeroed when leaving scope.
    let low = super::locked::chars(chars.iter().map(|&c| lower(c)))?;
    let low = low.expose();
    let leet = super::locked::chars(low.iter().map(|&c| unleet(c)))?;
    let leet = leet.expose();
    let mut marked = mask(chars.len())?;
    let repetition = mark_runs(low, marked.expose_mut(), |a, b| a == b);
    let sequence = mark_runs(low, marked.expose_mut(), |a, b| {
        a.is_alphanumeric() && b.is_alphanumeric() && (a as u32).abs_diff(b as u32) == 1
    });
    let keyboard = mark_substrings(low, KEYBOARD_ROWS, true, marked.expose_mut());
    // Blocklisted words always reduce entropy; rejection only if they make up at
    // least a third (otherwise ordinary sentences such as "... test ..." would fail).
    let mut words = mask(chars.len())?;
    mark_substrings(low, BLOCKLIST, false, words.expose_mut());
    mark_substrings(leet, BLOCKLIST, false, words.expose_mut());
    let covered = words.expose().iter().filter(|w| **w).count();
    let blocklisted = covered > 0 && covered * 3 >= chars.len();
    marked
        .expose_mut()
        .iter_mut()
        .zip(words.expose())
        .for_each(|(m, w)| *m |= *w);
    let reasons = [
        (repetition, Reason::Repetition),
        (sequence, Reason::Sequence),
        (keyboard, Reason::KeyboardPattern),
        (blocklisted, Reason::Blocklisted),
    ]
    .into_iter()
    .filter_map(|(hit, reason)| hit.then_some(reason))
    .collect();
    Ok(Found { marked, reasons })
}

fn mask(len: usize) -> Result<SecretWorkspace<bool>> {
    Ok(SecretWorkspace::zeroed(len)?)
}

/// Marks runs ≥ `MIN_RUN` where adjacent characters satisfy `rel`.
fn mark_runs(s: &[char], marked: &mut [bool], rel: impl Fn(char, char) -> bool) -> bool {
    let mut hit = false;
    let mut start = 0;
    for i in 1..=s.len() {
        let related = i < s.len() && rel(s[i - 1], s[i]);
        if !related || !same_direction(s, start, i) {
            if i - start >= MIN_RUN {
                marked[start..i].iter_mut().for_each(|m| *m = true);
                hit = true;
            }
            // The turning point of `babcd` already belongs to the new run.
            start = if related { i - 1 } else { i };
        }
    }
    hit
}

/// Sequences must run in one direction (abc, not aba).
fn same_direction(s: &[char], start: usize, i: usize) -> bool {
    if i < start + 2 {
        return true;
    }
    let step = |a: char, b: char| i64::from(b as u32) - i64::from(a as u32);
    step(s[i - 2], s[i - 1]) == step(s[i - 1], s[i])
}

/// Marks occurrences of the patterns (≥ `MIN_RUN`); with `fragments` also
/// sub-slices and reversals (keyboard rows).
fn mark_substrings(s: &[char], list: &[&str], fragments: bool, marked: &mut [bool]) -> bool {
    let mut hit = false;
    for entry in list {
        let fwd: Vec<char> = entry.chars().collect();
        let rev: Vec<char> = fwd.iter().rev().copied().collect();
        let variants = if fragments { vec![fwd, rev] } else { vec![fwd] };
        for pattern in &variants {
            let min = if fragments { MIN_RUN } else { pattern.len() };
            for len in (min..=pattern.len()).rev() {
                for piece in pattern.windows(len) {
                    hit |= mark_piece(s, piece, marked);
                }
            }
        }
    }
    hit
}

fn mark_piece(s: &[char], piece: &[char], marked: &mut [bool]) -> bool {
    let mut hit = false;
    if piece.is_empty() || piece.len() > s.len() {
        return false;
    }
    for start in 0..=s.len() - piece.len() {
        if &s[start..start + piece.len()] == piece {
            marked[start..start + piece.len()]
                .iter_mut()
                .for_each(|m| *m = true);
            hit = true;
        }
    }
    hit
}
