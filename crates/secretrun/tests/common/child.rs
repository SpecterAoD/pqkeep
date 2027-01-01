//! Searches a process of its own: the parent calculates the patterns and hands them over inverted, so that the child
//! holds only what the examined code leaves behind. One child per case, because memory is process-wide. If the values are
//! only known once the work is done, the child asks for the patterns afterwards (`*_later`).

// Not every test program uses everything.
#![allow(dead_code, clippy::unwrap_used, clippy::panic)]

use std::fs::File;
use std::io::{BufRead, BufReader, Read, Write, pipe};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::OnceLock;

use super::derived::Form;
use super::residue::scan;

const CASE: &str = "SECRETRUN_DERIVED_CASE";
const PATTERNS: &str = "SECRETRUN_DERIVED_PATTERNS";
const HITS: &str = "hits=";
const DONE: &str = "work done, patterns please";

/// Patterns received after the work. Not on the heap: they could overwrite there what the work left.
static LATER: OnceLock<([u8; 4096], usize)> = OnceLock::new();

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
    let mut file = File::open(path).unwrap();
    let len = usize::try_from(file.metadata().unwrap().len()).unwrap();
    let mut secret = secretrun::SecretBytes::zeroed_allow_mlock(len, cfg!(windows)).unwrap();
    file.read_exact(secret.expose_mut()).unwrap();
    secret
}

/// Without the buffer of the standard library, which lies on the heap.
fn unbuffered_stdin() -> File {
    #[cfg(unix)]
    let handle = std::os::fd::AsFd::as_fd(&std::io::stdin()).try_clone_to_owned();
    #[cfg(windows)]
    let handle = std::os::windows::io::AsHandle::as_handle(&std::io::stdin()).try_clone_to_owned();
    File::from(handle.unwrap())
}

/// Tells the parent of a `*_later` case that the work is done and waits for the patterns.
pub fn receive_patterns() {
    println!("{DONE}");
    let mut stdin = unbuffered_stdin();
    let (mut text, mut len) = ([0; 4096], 0);
    loop {
        assert!(len < text.len(), "too many patterns");
        match stdin.read(&mut text[len..]).unwrap() {
            0 => break,
            n => len += n,
        }
    }
    LATER.set((text, len)).unwrap();
}

/// The inverted patterns of a child.
fn patterns() -> Vec<Vec<u8>> {
    let text = LATER.get().map_or_else(
        || std::env::var(PATTERNS).unwrap(),
        |(text, len)| String::from_utf8(text[..*len].to_vec()).unwrap(),
    );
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

/// This program, to run only `test` as the child `case`.
fn command(test: &str, case: &str) -> Command {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args(["--exact", "--nocapture", "--test-threads=1", test])
        .env(CASE, case);
    command
}

/// The patterns of all forms as text.
fn encoded(forms: &[Form]) -> String {
    let hex = |part: &Vec<u8>| -> String {
        let digits = part.iter().flat_map(|b| [b >> 4, b & 15]);
        digits
            .map(|d| char::from_digit(d.into(), 16).unwrap())
            .collect()
    };
    let patterns: Vec<String> = forms.iter().flat_map(|f| &f.parts).map(hex).collect();
    patterns.join(",")
}

/// The hits per form and pattern from the output of a child that succeeded.
fn parsed(printed: &str, forms: &[Form]) -> Option<Vec<Vec<usize>>> {
    let (counts, _) = printed.split_once(HITS)?.1.split_once('.')?;
    let mut counts = counts.split(' ').map(|count| count.parse().unwrap());
    let hits: Vec<Vec<usize>> = forms
        .iter()
        .map(|form| counts.by_ref().take(form.parts.len()).collect())
        .collect();
    let complete = hits
        .iter()
        .zip(forms)
        .all(|(h, f)| h.len() == f.parts.len());
    (complete && counts.next().is_none()).then_some(hits)
}

/// Runs `test` of this program again as `case`; returns the hits per form and pattern.
pub fn hits(test: &str, case: &str, forms: &[Form]) -> Vec<Vec<usize>> {
    let mut command = command(test, case);
    let out = command.env(PATTERNS, encoded(forms)).output().unwrap();
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout))
        .and_then(|printed| parsed(&printed, forms))
        .unwrap_or_else(|| panic!("{test}, {case}: no measurement: {out:?}"))
}

/// Like [`hits`], but `forms` calculates the patterns after the work of the child, which calls [`receive_patterns`].
fn hits_later(
    test: &str,
    case: &str,
    forms: impl FnOnce() -> Vec<Form>,
) -> (Vec<Form>, Vec<Vec<usize>>) {
    let (output, writer) = pipe().unwrap();
    let mut command = command(test, case);
    command
        .stdin(Stdio::piped())
        .stderr(writer.try_clone().unwrap());
    let mut child = command.stdout(writer).spawn().unwrap();
    // Closes the write end here, so that the output ends with the child.
    drop(command);
    let (mut output, mut printed) = (BufReader::new(output), String::new());
    while !printed.contains(DONE) {
        let read = output.read_line(&mut printed).unwrap();
        assert!(read > 0, "{test}, {case}: work failed: {printed}");
    }
    let forms = forms();
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(encoded(&forms).as_bytes()).unwrap();
    drop(stdin);
    output.read_to_string(&mut printed).unwrap();
    let hits = Some(child.wait().unwrap())
        .filter(std::process::ExitStatus::success)
        .and_then(|_| parsed(&printed, &forms))
        .unwrap_or_else(|| panic!("{test}, {case}: no measurement: {printed}"));
    (forms, hits)
}

fn nothing_left(test: &str, case: &str, forms: &[Form], hits: &[Vec<usize>]) {
    let left: Vec<String> = forms
        .iter()
        .zip(hits)
        .filter(|(_, hits)| hits.iter().any(|n| *n > 0))
        .map(|(form, hits)| format!("{}: {hits:?}", form.name))
        .collect();
    assert!(left.is_empty(), "{test}, {case}: left behind: {left:?}");
}

fn all_found(test: &str, case: &str, forms: &[Form], hits: &[Vec<usize>]) {
    for (form, hits) in forms.iter().zip(hits) {
        assert!(
            !hits.is_empty() && hits.iter().all(|n| *n > 0),
            "{test}, {case}: control does not find {}: {hits:?}",
            form.name
        );
    }
}

/// Fails if `case` left any pattern behind; names every form concerned.
pub fn assert_nothing_left(test: &str, case: &str, forms: &[Form]) {
    nothing_left(test, case, forms, &hits(test, case, forms));
}

/// Fails unless the search finds a copy of every pattern in the control `case`.
pub fn assert_all_found(test: &str, case: &str, forms: &[Form]) {
    all_found(test, case, forms, &hits(test, case, forms));
}

/// [`assert_nothing_left`] with patterns that `forms` calculates after the work.
pub fn assert_nothing_left_later(test: &str, case: &str, forms: impl FnOnce() -> Vec<Form>) {
    let (forms, hits) = hits_later(test, case, forms);
    nothing_left(test, case, &forms, &hits);
}

/// [`assert_all_found`] with patterns that `forms` calculates after the work.
pub fn assert_all_found_later(test: &str, case: &str, forms: impl FnOnce() -> Vec<Form>) {
    let (forms, hits) = hits_later(test, case, forms);
    all_found(test, case, &forms, &hits);
}
