//! DE: #397: `--case-sensitive` auf einem Ziel ohne Unterscheidung der Schreibweise, Reste der Probe.
//! EN: #397: `--case-sensitive` on a target that ignores case, leftovers of the probe.
#![allow(clippy::unwrap_used)]

use std::fs;

use super::paths::{PathSet, case_collision};
use super::race_tests::{encrypt, pass};
use super::{DecryptOptions, Unlock, decrypt_with_options};
use crate::Error;
use crate::fault_fixture_tests::assert_no_temps;
use crate::fs_test_switches::ignoring_case;

#[test]
fn a_target_ignoring_case_is_refused_only_with_the_option() {
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("src");
    fs::create_dir_all(source.join("d")).unwrap();
    fs::write(source.join("d/a"), b"inhalt / content").unwrap();
    let (enc, pass) = (root.path().join("x.pqkf"), pass());
    encrypt(&source, &enc, &pass).unwrap();
    let decrypt = |name: &str, yes| {
        let options = DecryptOptions::default().case_sensitive(yes);
        let unlock = Unlock::Passphrase(pass.as_ref());
        decrypt_with_options(&enc, &root.path().join(name), &unlock, None, options)
    };
    let switch = ignoring_case();
    let field = "case_insensitive_target";
    assert_eq!(
        decrypt("a", true).err(),
        Some(Error::InvalidInput { field })
    );
    assert!(!root.path().join("a").exists());
    assert_no_temps(root.path());
    decrypt("b", false).unwrap();
    drop(switch);
    // DE: Die Probe bleibt nicht im Ergebnis. EN: The probe does not stay in the result.
    decrypt("c", true).unwrap();
    let names: Vec<_> = fs::read_dir(root.path().join("c"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(names, ["d"]);
}

/// DE: Schreib- und Leseregel müssen übereinstimmen. EN: Writing and reading rules must agree.
#[test]
fn the_source_check_and_the_reader_agree() {
    for (left, right, same) in [
        ("a/B", "A/b", true),
        ("ΟΣ", "ος", true),
        ("İ", "i\u{307}", true),
        ("a-", "a", false),
        ("a/b", "a-b", false),
        ("ß", "ss", false),
    ] {
        assert_eq!(case_collision([left, "m", right].into_iter()), same);
        let parts = |path: &'static str| path.split('/').collect::<Vec<_>>();
        let mut set = PathSet::default();
        set.insert(&parts(left), true).unwrap();
        assert_eq!(set.insert(&parts(right), true).is_err(), same, "{left}");
        let mut set = PathSet::case_sensitive();
        set.insert(&parts(left), true).unwrap();
        set.insert(&parts(right), true).unwrap();
        assert!(set.insert(&parts(right), true).is_err());
    }
}
