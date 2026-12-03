#![allow(clippy::unwrap_used)]
use super::*;

#[test]
fn impossible_allocation_fails_before_population_and_leaves_valid_empty_storage() {
    let mut storage = EncodedPath::empty();
    assert_eq!(
        storage.prepare(usize::MAX).unwrap_err().kind(),
        io::ErrorKind::OutOfMemory
    );
    assert!(storage.as_path().as_os_str().is_empty());
    storage.prepare(8).unwrap();
    storage.append_text("public").unwrap();
    assert_eq!(storage.as_path(), Path::new("public"));
}

#[test]
fn sealed_encoding_preserves_capacity_and_rejects_overflow_without_mutation() {
    let mut storage = EncodedPath::empty();
    storage.prepare(32).unwrap();
    let range = storage.allocation_range();
    storage.append_os(OsStr::new("public/ä")).unwrap();
    assert_eq!(storage.as_path(), Path::new("public/ä"));
    assert!(storage.append_text(&"x".repeat(33)).is_err());
    assert_eq!(storage.as_path(), Path::new("public/ä"));
    let stable = range == storage.allocation_range();
    assert!(stable);
    assert!(storage.prepare(64).is_err());
}

#[test]
fn wiping_keeps_all_initialized_storage_zero_before_free() {
    let mut storage = EncodedPath::empty();
    storage.prepare(8192).unwrap();
    assert_eq!(storage.bytes.len(), storage.bytes.capacity());
    assert!(storage.bytes.iter().all(|byte| *byte == 0));
    storage.append_text("public fixture").unwrap();
    let range = storage.allocation_range();
    storage.zeroize();
    assert!(storage.as_path().as_os_str().is_empty());
    assert!(storage.bytes.iter().all(|byte| *byte == 0));
    let stable = range == storage.allocation_range();
    assert!(stable);
}

#[cfg(unix)]
#[test]
fn raw_unix_names_roundtrip_without_unicode_conversion() {
    use std::os::unix::ffi::OsStrExt;
    let mut storage = EncodedPath::empty();
    storage.prepare(64).unwrap();
    storage
        .append_os(OsStr::from_bytes(b"public/\xff"))
        .unwrap();
    storage.append_text("/").unwrap();
    storage.append_os(OsStr::from_bytes(b"\x80")).unwrap();
    assert_eq!(
        storage.as_path().as_os_str().as_bytes(),
        b"public/\xff/\x80"
    );
}

#[cfg(windows)]
#[test]
fn independent_surrogates_require_an_ascii_boundary() {
    use std::ffi::OsString;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    let mut storage = EncodedPath::empty();
    storage.prepare(32).unwrap();
    storage.append_os(&OsString::from_wide(&[0xd800])).unwrap();
    assert!(storage.append_os(&OsString::from_wide(&[0xdc00])).is_err());
    assert!(storage.as_path().as_os_str().encode_wide().eq([0xd800]));
    storage.append_text("\\").unwrap();
    storage.append_os(&OsString::from_wide(&[0xdc00])).unwrap();
    assert!(
        storage
            .as_path()
            .as_os_str()
            .encode_wide()
            .eq([0xd800, 92, 0xdc00])
    );
}

#[cfg(windows)]
#[test]
fn every_native_unit_roundtrips_including_unpaired_surrogates() {
    use std::ffi::OsString;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    for unit in u16::MIN..=u16::MAX {
        let mut storage = EncodedPath::empty();
        storage.prepare(8).unwrap();
        storage.append_os(&OsString::from_wide(&[unit])).unwrap();
        assert!(storage.as_path().as_os_str().encode_wide().eq([unit]));
    }
}
