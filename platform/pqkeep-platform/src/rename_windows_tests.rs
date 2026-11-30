//! DE: SDK-Geometrie anhand oeffentlicher UTF16-Fixtures ohne neue Raw-Leihe pruefen.
//! EN: Check SDK geometry using public UTF16 fixtures without new raw borrowing.
#![allow(clippy::unwrap_used)]

use super::*;

fn bytes(words: &[u64]) -> Vec<u8> {
    words.iter().flat_map(|word| word.to_ne_bytes()).collect()
}

#[test]
fn actual_sdk_header_and_utf16_tail_match_the_documented_layout_and_wipe() {
    let mut request = RenameInfo::empty();
    let mut output = vec![0; RENAME_STORAGE_WORDS];
    let name = [65, 0xd800, 0xdc00, 0];
    request.fill(&name, true, &mut output).unwrap();
    let actual = bytes(&output);
    assert_eq!(actual[0], 1);
    let root = std::mem::offset_of!(FILE_RENAME_INFO, RootDirectory);
    assert!(
        actual[root..root + size_of::<windows_sys::Win32::Foundation::HANDLE>()]
            .iter()
            .all(|b| *b == 0)
    );
    let length = std::mem::offset_of!(FILE_RENAME_INFO, FileNameLength);
    assert_eq!(
        u32::from_ne_bytes(actual[length..length + 4].try_into().unwrap()),
        6
    );
    let offset = std::mem::offset_of!(FILE_RENAME_INFO, FileName);
    let expected: Vec<u8> = name.iter().flat_map(|unit| unit.to_ne_bytes()).collect();
    assert_eq!(&actual[offset..offset + expected.len()], &expected);
    assert!(actual[offset + expected.len()..].iter().all(|b| *b == 0));
    request.zeroize();
    output.zeroize();
    assert_eq!(request.used, 0);
    assert!(output.iter().all(|word| *word == 0));
}

#[test]
fn maximum_terminated_name_fits_and_smaller_sdk_destinations_are_rejected() {
    let mut request = RenameInfo::empty();
    let mut name = vec![65; 32768];
    *name.last_mut().unwrap() = 0;
    let mut output = vec![0; RENAME_STORAGE_WORDS];
    request.fill(&name, false, &mut output).unwrap();
    assert!(usize::try_from(request.used).unwrap() <= size_of_val(output.as_slice()));
    assert_eq!(
        request.fill(&name, false, &mut []).unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
    assert_eq!(
        request.fill(&name, false, &mut [0]).unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
    name.push(0);
    assert_eq!(
        request.fill(&name, false, &mut output).unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
}
