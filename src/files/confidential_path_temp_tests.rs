//! DE: Echte Temporaernamen und ihre konkreten gesperrten Formatierrecords.
//! EN: Actual temporary names and their concrete protected formatting records.
#![allow(clippy::unwrap_used)]

use super::*;
use crate::locked_owner_test_support::locked;

fn physical(state: &State<'_>) {
    locked(state);
    locked(&state.source);
    locked(&state.parent);
    locked(&state.name);
    locked(&state.suffix);
    locked(&state.filename);
    locked(&state.tag);
    locked(&state.nonce);
    locked(state.nonce.expose());
    locked(&state.hex);
    locked(state.hex.expose());
    locked(&state.position);
    locked(&state.byte);
    #[cfg(windows)]
    {
        let mut query =
            SecretState::new(pqkeep_platform::memory_fixture::MemoryLockQuery::empty()).unwrap();
        let address = std::ptr::from_ref(state).addr();
        assert!(query.get_mut().is_locked(address).unwrap());
        assert!(
            query
                .get_mut()
                .is_locked(address + size_of_val(state) - 1)
                .unwrap()
        );
    }
}

#[test]
fn actual_temporary_name_state_prelocks_nonce_formatting_and_presence() {
    let mut protected = empty_state().unwrap();
    physical(protected.get());
    protected.get_mut().source =
        Some(ConfidentialPath::from_path(Path::new("public parent/öffentlicher Name")).unwrap());
    prepare_source(protected.get_mut()).unwrap();
    suffix(protected.get_mut()).unwrap();
    physical(protected.get());
    assert_eq!(protected.get().position, 8);
    assert!(
        protected
            .get()
            .hex
            .expose()
            .iter()
            .all(u8::is_ascii_hexdigit)
    );
    let address = std::ptr::from_ref(protected.get());
    let mut moved = Box::new(protected);
    assert!(std::ptr::eq(address, std::ptr::from_ref(moved.get())));
    physical(moved.get());
    moved.get_mut().zeroize();
    locked(moved.get());
    assert!(moved.get().source.is_none());
    assert!(moved.get().parent.is_none());
    assert!(moved.get().name.is_none());
    assert!(moved.get().suffix.is_none());
    assert!(moved.get().nonce.expose().iter().all(|&value| value == 0));
    assert!(moved.get().hex.expose().iter().all(|&value| value == 0));
    assert_eq!(moved.get().position, 0);
    assert_eq!(moved.get().byte, 0);
}

#[test]
fn actual_temporary_producer_preserves_shape_tag_parent_and_unique_nonce() {
    let tag = ConfidentialText::from_text("0123456789abcdef").unwrap();
    for source in ["public", "public parent/öffentlicher Name", "./public"] {
        let plain = Path::new(source);
        let output = path(plain, Some(&tag)).unwrap();
        let duplicate = path(plain, Some(&tag)).unwrap();
        assert_ne!(output.expose(), duplicate.expose());
        assert_eq!(output.expose().parent(), plain.parent());
        let name = output.expose().file_name().unwrap().to_str().unwrap();
        let prefix = format!(
            ".{}.tmp-0123456789abcdef",
            plain.file_name().unwrap().to_str().unwrap()
        );
        let nonce = name.strip_prefix(&prefix).unwrap();
        assert_eq!(nonce.len(), 16);
        assert!(
            nonce
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        );
    }
    for invalid in ["", ".", "..", "/"] {
        assert!(matches!(
            path(Path::new(invalid), None),
            Err(Error::InvalidInput { field: "path" })
        ));
    }
}

#[cfg(unix)]
#[test]
fn actual_temporary_producer_keeps_non_utf8_file_names() {
    use std::{ffi::OsStr, os::unix::ffi::OsStrExt};
    let source = Path::new(OsStr::from_bytes(b"public/\xff\xfe"));
    let output = crate::fsutil::temp_path(source).unwrap();
    let name = output.expose().file_name().unwrap().as_bytes();
    assert!(name.starts_with(b".\xff\xfe.tmp-"));
    assert_eq!(name.len(), 3 + 5 + 16);
    assert_eq!(output.expose().parent(), source.parent());
}

#[cfg(windows)]
#[test]
fn actual_temporary_producer_keeps_independent_native_surrogates() {
    use std::{
        ffi::OsString,
        os::windows::ffi::{OsStrExt, OsStringExt},
    };
    let source = OsString::from_wide(&[0x61, 0xd800, 0x62, 0xdc00]);
    let output = path(Path::new(&source), None).unwrap();
    let units: Vec<u16> = output.expose().as_os_str().encode_wide().collect();
    assert!(units.starts_with(&[46, 0x61, 0xd800, 0x62, 0xdc00, 46, 116, 109, 112, 45]));
    assert_eq!(units.len(), 26);
}
