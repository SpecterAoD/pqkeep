#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;

#[test]
fn base32_matches_rfc4648_vectors() {
    // DE: RFC 4648 „foobar“ ist kürzer; hier 16 Nullbytes und 16 × 0xff als feste Werte.
    // EN: RFC 4648 "foobar" is shorter; here 16 zero bytes and 16 × 0xff as fixed values.
    assert_eq!(fixture_name([0u8; 16]), format!("{}.pqkf", "a".repeat(26)));
    assert_eq!(
        fixture_name([0xffu8; 16]),
        format!("{}4.pqkf", "7".repeat(25))
    );
}

#[test]
fn random_names_have_fixed_shape_and_differ() {
    let names: std::collections::BTreeSet<ConfidentialText> =
        (0..64).map(|_| random_name().unwrap()).collect();
    assert_eq!(names.len(), 64);
    for n in &names {
        assert_eq!(n.expose().unwrap().len(), RANDOM_NAME_LEN + 5);
        assert!(is_random_name(n.expose().unwrap()));
    }
}

#[test]
fn recognises_only_random_shapes() {
    assert!(is_random_name("abcdefghijklmnopqrstuvwxyz.pqkf"));
    assert!(!is_random_name("abcdefghijklmnopqrstuvwxy.pqkf"));
    assert!(!is_random_name("ABCDEFGHIJKLMNOPQRSTUVWXYZ.pqkf"));
    assert!(!is_random_name("abcdefghijklmnopqrstuvwx01.pqkf"));
    assert!(!is_random_name("abcdefghijklmnopqrstuvwxyz.txt"));
    assert!(!is_random_name("abcdefghijklmnopqrstuvwxyzpqkf"));
    assert!(!is_random_name("steuer-2026.pdf.pqkf"));
}

#[test]
fn random_target_is_free_and_in_dir() {
    let dir = tempfile::tempdir().unwrap();
    let p = random_target(dir.path()).unwrap();
    assert_eq!(p.parent(), Some(dir.path()));
    assert!(!p.exists());
}

fn fixture_name(entropy: [u8; 16]) -> String {
    let mut state = NameState::empty().unwrap();
    state.get_mut().entropy = entropy;
    state.get_mut().encode().unwrap();
    String::from_utf8(state.get().output.as_ref().unwrap().expose().to_vec()).unwrap()
}

pub(super) fn name_record(state: &NameState) {
    physical(state);
    physical(&state.entropy);
    if let Some(output) = &state.output {
        physical(output.expose());
    }
}

fn physical<T: ?Sized>(value: &T) {
    crate::locked_owner_test_support::locked(value);
}

#[cfg(unix)]
#[test]
fn random_target_metadata_error_is_never_reported_as_a_free_candidate() {
    let root = tempfile::tempdir().unwrap();
    let file = root.path().join("public-file");
    std::fs::write(&file, b"preserve").unwrap();
    assert!(matches!(random_target(&file), Err(Error::Io(_))));
    assert_eq!(std::fs::read(&file).unwrap(), b"preserve");
    assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 1);
}

#[test]
fn random_name_unwind_releases_kernel_locks() {
    crate::locked_owner_test_support::isolated_test(
        "files::random_name::tests::name_cleanup_child",
        "PQKEEP_NAME_CLEANUP",
    );
}

#[test]
#[ignore = "DE/EN: Eigenes begrenztes Kind / own bounded child"]
fn name_cleanup_child() {
    assert_eq!(std::env::var("PQKEEP_NAME_CLEANUP").unwrap(), "1");
    drop(random_name().unwrap());
    let before = crate::hardening::memlock::stats().locked_pages;
    assert!(
        std::panic::catch_unwind(|| {
            let name = random_name().unwrap();
            physical(name.expose().unwrap().as_bytes());
            std::panic::resume_unwind(Box::new(()));
        })
        .is_err()
    );
    assert_eq!(crate::hardening::memlock::stats().locked_pages, before);
}

#[cfg(target_os = "linux")]
#[test]
fn random_name_kernel_denial_propagates_without_changing_parent() {
    use rustix::process::{Resource, getrlimit};
    let before = getrlimit(Resource::Memlock);
    crate::locked_owner_test_support::isolated_test(
        "files::random_name::tests::name_denial_child",
        "PQKEEP_NAME_DENIAL",
    );
    assert_eq!(getrlimit(Resource::Memlock), before);
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "DE/EN: Eigenes begrenztes Kind / own bounded child"]
fn name_denial_child() {
    use rustix::process::{Resource, getrlimit, setrlimit};
    assert_eq!(std::env::var("PQKEEP_NAME_DENIAL").unwrap(), "1");
    drop(random_name().unwrap());
    let mut limit = getrlimit(Resource::Memlock);
    limit.current = Some(0);
    setrlimit(Resource::Memlock, limit).unwrap();
    let mut retained = Vec::with_capacity(4096);
    let mut denied = false;
    for _ in 0..4096 {
        match random_name() {
            Ok(name) => retained.push(name),
            Err(error) => {
                assert_eq!(error, Error::MemoryLock);
                denied = true;
                break;
            }
        }
    }
    assert!(denied);
}

#[test]
fn random_target_invalid_input_is_not_reported_free() {
    let root = tempfile::tempdir().unwrap();
    // DE: NUL ist auf beiden Plattformen ungültig; Überlänge meldet Windows als NotFound.
    // EN: NUL is invalid on both platforms; Windows classifies excessive length as NotFound.
    let directory = root.path().join("invalid\0component");
    let candidate = directory.join("public-probe");
    let expected = std::fs::symlink_metadata(&candidate).unwrap_err().kind();
    assert_eq!(expected, std::io::ErrorKind::InvalidInput);
    assert_eq!(random_target(&directory).unwrap_err(), Error::Io(expected));
    assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 0);
}
