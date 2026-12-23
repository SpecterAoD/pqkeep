//! DE: #338: Ein beim Entschlüsseln eines Ordners untergeschobener fremder Ordner (gleicher
//! Eigentümer, 0700, mit Inhalt) wird nie übernommen und nie geleert.
//! EN: #338: a foreign directory substituted while decrypting a folder (same owner, 0700, with
//! content) is never adopted and never emptied.
#![allow(clippy::unwrap_used)]
use super::race_tests::{encrypt, pass};
use crate::fault_fixture_tests::plan;
use crate::fault_io_tests::{Action, Point, Scope};
use crate::files::{self, Unlock};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

fn adopt_victim_dir(temp: &Path) {
    let root = temp.parent().unwrap();
    fs::rename(temp, root.join("moved")).unwrap();
    fs::rename(root.join("victim"), temp).unwrap();
}

#[test]
fn race_338_substituted_temp_dir_keeps_its_content() {
    let root = tempfile::tempdir().unwrap();
    let pass = pass();
    let src = root.path().join("src");
    fs::create_dir(&src).unwrap();
    fs::write(src.join("a"), b"content").unwrap();
    let archive = root.path().join("archive.pqkf");
    encrypt(&src, &archive, &pass).unwrap();
    let victim = root.path().join("victim");
    fs::create_dir(&victim).unwrap();
    fs::write(victim.join("important.txt"), b"victim data").unwrap();
    fs::set_permissions(&victim, fs::Permissions::from_mode(0o700)).unwrap();
    let scope = Scope::new(
        root.path(),
        plan(Point::AfterTempCreate, Action::Run(adopt_victim_dir)),
    );
    let out = root.path().join("out");
    let result = files::decrypt(&archive, &out, &Unlock::Passphrase(pass.as_ref()));
    scope.finish();
    assert!(result.is_err());
    let kept = fs::read_dir(root.path())
        .unwrap()
        .map(|e| e.unwrap().path().join("important.txt"))
        .filter(|p| fs::read(p).is_ok_and(|b| b == b"victim data"))
        .count();
    assert_eq!(kept, 1, "victim content lost");
    assert!(!out.exists());
}

#[test]
fn race_338_factor_in_world_writable_directory_is_refused() {
    let root = tempfile::tempdir().unwrap();
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o777)).unwrap();
    let result = crate::crypto::factor::Factor::create(&root.path().join("factor"));
    assert_eq!(
        result,
        Err(crate::Error::InvalidInput {
            field: "shared_directory"
        })
    );
    assert_eq!(fs::read_dir(root.path()).unwrap().count(), 0);
}

#[test]
fn race_338_without_proc_directory_output_needs_an_unshared_parent() {
    // DE: Ohne `/proc/self/fd` liefen Schreiben/Aufräumen über Namen (#434-Review).
    // EN: Without `/proc/self/fd` writing/cleanup would work by name (#434 review).
    let _no_proc = crate::fs_test_switches::without_proc();
    let root = tempfile::tempdir().unwrap();
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o777)).unwrap();
    let refused = crate::io::output::TempOutput::dir(&root.path().join("out"));
    assert!(matches!(
        refused,
        Err(crate::Error::InvalidInput {
            field: "shared_directory"
        })
    ));
    assert_eq!(fs::read_dir(root.path()).unwrap().count(), 0);
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
    crate::io::output::TempOutput::dir(&root.path().join("out"))
        .unwrap()
        .publish()
        .unwrap();
}

#[test]
fn race_338_emptiness_is_read_from_the_opened_directory() {
    let root = tempfile::tempdir().unwrap();
    let name = root.path().join("temp");
    fs::create_dir(&name).unwrap();
    fs::write(name.join("content"), b"x").unwrap();
    let opened = fs::File::open(&name).unwrap();
    // DE: Name gegen einen leeren Ordner tauschen. EN: Swap the name for an empty directory.
    fs::rename(&name, root.path().join("moved")).unwrap();
    fs::create_dir(&name).unwrap();
    assert!(!crate::io::output_guard::is_empty(&opened).unwrap());
    let empty = fs::File::open(&name).unwrap();
    fs::rename(&name, root.path().join("moved-empty")).unwrap();
    fs::rename(root.path().join("moved"), &name).unwrap();
    assert!(crate::io::output_guard::is_empty(&empty).unwrap());
}

#[test]
fn race_338_directory_output_into_write_only_parent_still_works() {
    // DE: 0300 (schreiben, durchsuchen, nicht lesen) ging vor #434 – die neue Prüfung darf das nicht
    //     brechen (#434-Review). EN: 0300 worked before #434 – the new probe must not break it.
    let root = tempfile::tempdir().unwrap();
    let parent = root.path().join("dropbox");
    fs::create_dir(&parent).unwrap();
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o300)).unwrap();
    let result = crate::io::output::TempOutput::dir(&parent.join("out"))
        .and_then(crate::io::output::TempOutput::publish);
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).unwrap();
    result.unwrap();
    assert!(parent.join("out").is_dir());
}
