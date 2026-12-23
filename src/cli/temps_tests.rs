//! DE: Tests für die Reste-Erkennung (#338 PR 5). EN: Tests for leftover detection (#338 PR 5).
#![allow(clippy::unwrap_used)]

use std::fs::{self, File};
use std::path::Path;
use std::time::{Duration, SystemTime};

use super::{find, is_temp_name, remove};

const HEX16: &str = "0123456789abcdef";

fn age(path: &Path, secs: u64) {
    let when = SystemTime::now() - Duration::from_secs(secs);
    let mut options = File::options();
    options.write(true);
    let file = options.open(path).or_else(|_| File::open(path)).unwrap();
    file.set_modified(when).unwrap();
}

/// DE: Pfade der gefundenen Reste. EN: Paths of the found leftovers.
fn paths(found: &[pqkeep::io::Leftover]) -> Vec<std::path::PathBuf> {
    found.iter().map(|l| l.path().to_path_buf()).collect()
}

fn old_file(dir: &Path, name: &str) -> std::path::PathBuf {
    let path = dir.join(name);
    fs::write(&path, b"klartext").unwrap();
    age(&path, 3600);
    path
}

#[test]
fn temp_names_match_only_own_pattern() {
    assert!(is_temp_name(&format!(".a.txt.tmp-{HEX16}"), "a.txt"));
    assert!(is_temp_name(&format!(".a.txt.tmp-{HEX16}{HEX16}"), "a.txt"));
    assert!(!is_temp_name(&format!(".b.txt.tmp-{HEX16}"), "a.txt"));
    assert!(!is_temp_name(&format!("a.txt.tmp-{HEX16}"), "a.txt"));
    assert!(!is_temp_name(".a.txt.tmp-0123456789ABCDEF", "a.txt"));
    assert!(!is_temp_name(".a.txt.tmp-0123", "a.txt"));
    assert!(!is_temp_name(&format!(".a.txt.tmp-{HEX16}x"), "a.txt"));
}

#[test]
fn finds_only_old_matching_leftovers() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("a.txt");
    let old = old_file(dir.path(), &format!(".a.txt.tmp-{HEX16}"));
    // DE/EN: zu jung, fremder Name / too young, other name
    fs::write(
        dir.path().join(format!(".a.txt.tmp-{}", "f".repeat(16))),
        b"x",
    )
    .unwrap();
    old_file(dir.path(), &format!(".b.txt.tmp-{HEX16}"));
    old_file(dir.path(), "a.txt.bak");
    assert_eq!(paths(&find(&target)), vec![old]);
}

#[test]
fn an_old_leftover_is_removed() {
    let dir = tempfile::tempdir().unwrap();
    let leftover = old_file(dir.path(), &format!(".a.txt.tmp-{HEX16}"));
    let found = find(&dir.path().join("a.txt"));
    assert_eq!(paths(&found), vec![leftover.clone()]);
    remove(&found[0]).unwrap();
    assert!(!leftover.exists());
}

#[test]
fn directories_are_never_leftovers() {
    let dir = tempfile::tempdir().unwrap();
    let other = dir.path().join(format!(".a.txt.tmp-{HEX16}"));
    fs::create_dir(&other).unwrap();
    age(&other, 3600);
    assert_eq!(find(&dir.path().join("a.txt")).len(), 0);
}

#[test]
fn control_characters_in_paths_are_escaped() {
    assert_eq!(super::shown(Path::new("a\n\u{1b}[2J")), "a\\n\\u{1b}[2J");
    assert_eq!(super::shown(Path::new("bericht ä.txt")), "bericht ä.txt");
}

#[test]
fn symlinks_are_never_leftovers() {
    let dir = tempfile::tempdir().unwrap();
    let elsewhere = old_file(dir.path(), "wichtig");
    let link = dir.path().join(format!(".a.txt.tmp-{HEX16}"));
    std::os::unix::fs::symlink(&elsewhere, &link).unwrap();
    assert_eq!(
        paths(&find(&dir.path().join("a.txt"))),
        Vec::<std::path::PathBuf>::new()
    );
}

#[test]
fn target_without_name_finds_nothing() {
    assert_eq!(
        paths(&find(Path::new("/"))),
        Vec::<std::path::PathBuf>::new()
    );
}

/// #338 part 4: between question and removal the name is swapped for another file – only the
/// inspected leftover may be removed.
#[test]
fn removal_is_bound_to_the_inspected_leftover() {
    let dir = tempfile::tempdir().unwrap();
    let leftover = old_file(dir.path(), &format!(".a.txt.tmp-{HEX16}"));
    let victim = dir.path().join("important");
    fs::write(&victim, b"important").unwrap();
    let found = find(&dir.path().join("a.txt"));
    assert_eq!(found.len(), 1);
    fs::rename(&leftover, dir.path().join("moved")).unwrap();
    fs::rename(&victim, &leftover).unwrap();
    let _ = remove(&found[0]);
    assert_eq!(
        fs::read(&leftover).unwrap(),
        b"important",
        "foreign file removed"
    );
}
