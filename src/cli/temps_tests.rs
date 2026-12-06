//! DE: Tests für die Reste-Erkennung (#338 PR 5). EN: Tests for leftover detection (#338 PR 5).
#![allow(clippy::unwrap_used)]

use std::fs::{self, File};
use std::path::Path;
use std::time::{Duration, SystemTime};

use super::{find, is_temp_name};

const HEX16: &str = "0123456789abcdef";

fn age(path: &Path, secs: u64) {
    let when = SystemTime::now() - Duration::from_secs(secs);
    let mut options = File::options();
    options.write(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // DE/EN: FILE_FLAG_BACKUP_SEMANTICS (Ordner öffnen / open directories)
        options.custom_flags(0x0200_0000);
    }
    let file = options.open(path).or_else(|_| File::open(path)).unwrap();
    file.set_modified(when).unwrap();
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
    assert_eq!(find(&target), vec![old]);
}

#[test]
fn finds_old_directory_and_removes_it() {
    let dir = tempfile::tempdir().unwrap();
    let leftover = dir.path().join(format!(".tree.tmp-{HEX16}"));
    fs::create_dir_all(leftover.join("sub")).unwrap();
    fs::write(leftover.join("sub/f"), b"x").unwrap();
    for path in [
        leftover.join("sub/f"),
        leftover.join("sub"),
        leftover.clone(),
    ] {
        age(&path, 3600);
    }
    let found = find(&dir.path().join("tree"));
    assert_eq!(found, vec![leftover.clone()]);
    #[cfg(target_os = "linux")]
    {
        super::candidates(&dir.path().join("tree"))[0]
            .remove()
            .unwrap();
        assert!(!leftover.exists());
    }
}

#[cfg(unix)]
#[test]
fn symlinks_are_never_leftovers() {
    let dir = tempfile::tempdir().unwrap();
    let elsewhere = old_file(dir.path(), "wichtig");
    let link = dir.path().join(format!(".a.txt.tmp-{HEX16}"));
    std::os::unix::fs::symlink(&elsewhere, &link).unwrap();
    assert_eq!(
        find(&dir.path().join("a.txt")),
        Vec::<std::path::PathBuf>::new()
    );
}

#[test]
fn target_without_name_finds_nothing() {
    assert_eq!(find(Path::new("/")), Vec::<std::path::PathBuf>::new());
}

#[test]
fn directory_with_recent_entry_counts_as_active() {
    // DE: Laufendes Entpacken: Wurzel alt, darunter frisch geschrieben (Codex-Fund #366).
    // EN: Running extraction: old root, freshly written below (Codex finding #366).
    let dir = tempfile::tempdir().unwrap();
    let active = dir.path().join(format!(".tree.tmp-{HEX16}"));
    fs::create_dir_all(active.join("sub")).unwrap();
    fs::write(active.join("sub/neu"), b"x").unwrap();
    for path in [active.join("sub"), active.clone()] {
        age(&path, 3600);
    }
    assert_eq!(
        find(&dir.path().join("tree")),
        Vec::<std::path::PathBuf>::new()
    );
}

#[test]
fn random_names_match_any_earlier_random_name() {
    let (a, b) = ("a".repeat(26), "b".repeat(26));
    let earlier = format!(".{b}.pqkf.tmp-{HEX16}");
    assert!(is_temp_name(&earlier, &format!("{a}.pqkf")));
    assert!(!is_temp_name(&earlier, "bericht.pdf.pqkf"));
    assert!(!is_temp_name(
        &format!(".x.pqkf.tmp-{HEX16}"),
        &format!("{a}.pqkf")
    ));
}

#[test]
fn also_adds_the_source_based_name_once() {
    let dir = tempfile::tempdir().unwrap();
    let leftover = old_file(dir.path(), &format!(".c.pqkf.tmp-{HEX16}"));
    super::also(&dir.path().join("c.pqkf"));
    let found = super::ALSO.lock().unwrap().take().map(|base| find(&base));
    assert_eq!(found, Some(vec![leftover]));
    assert!(super::ALSO.lock().unwrap().is_none());
}

#[cfg(target_os = "linux")]
#[test]
fn changed_recovery_candidate_is_left_in_place() {
    let dir = tempfile::tempdir().unwrap();
    let name = format!(".out.tmp-{HEX16}");
    let original = old_file(dir.path(), &name);
    let found = super::candidates(&dir.path().join("out"));
    assert_eq!(found.len(), 1);
    fs::rename(&original, dir.path().join("saved")).unwrap();
    let other = old_file(dir.path(), &name);
    assert!(found[0].remove().is_err());
    assert!(other.exists());
}
