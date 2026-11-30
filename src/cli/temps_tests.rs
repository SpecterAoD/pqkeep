//! DE: Tests für die Reste-Erkennung (#338 PR 5). EN: Tests for leftover detection (#338 PR 5).
#![allow(clippy::unwrap_used)]

use std::fs::{self, File};
use std::path::Path;
use std::time::{Duration, SystemTime};

use super::{find, is_temp_name, remove};

const HEX16: &str = "0123456789abcdef";
static ALSO_TEST: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[test]
fn retained_original_source_name_uses_the_locked_native_owner() {
    let _serial = ALSO_TEST.lock().unwrap();
    let root = tempfile::tempdir().unwrap();
    let name = root.path().join("public source ä😀");
    let path = pqkeep::files::ConfidentialPath::from_path(&name).unwrap();
    super::also(path).unwrap();
    let retained = super::ALSO.lock().unwrap().take().unwrap();
    assert_eq!(retained.expose(), name);
    let bytes = retained.expose().as_os_str().as_encoded_bytes();
    let first = bytes.as_ptr().addr();
    let last = first + bytes.len() - 1;
    assert!(pqkeep::hardening::memlock::is_locked(first));
    assert!(pqkeep::hardening::memlock::is_locked(last));
    #[cfg(windows)]
    {
        let mut query = pqkeep_platform::memory_fixture::MemoryLockQuery::empty();
        assert!(query.is_locked(first).unwrap());
        assert!(query.is_locked(last).unwrap());
    }
    assert_eq!(format!("{retained:?}"), "ConfidentialPath([REDACTED])");
}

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
    remove(&leftover).unwrap();
    assert!(!leftover.exists());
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
    let _serial = ALSO_TEST.lock().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let leftover = old_file(dir.path(), &format!(".c.pqkf.tmp-{HEX16}"));
    super::also(pqkeep::files::ConfidentialPath::from_path(&dir.path().join("c.pqkf")).unwrap())
        .unwrap();
    let found = super::ALSO
        .lock()
        .unwrap()
        .take()
        .map(|base| find(base.expose()));
    assert_eq!(found, Some(vec![leftover]));
    assert!(super::ALSO.lock().unwrap().is_none());
}
