//! OpenPGP armor and pre-filter (#479): never panic for any kind of data. What decryption hands to rPGP must be
//! recipient packets and encrypted data, without the packets around them (#648).
#![no_main]

use std::io::Cursor;

use libfuzzer_sys::fuzz_target;
use pqkeep_cli::openpgp::dearmor;
use pqkeep_cli::openpgp::pgp_filter::{Kind, check, message};

/// Tag of the packet that starts with this byte (new format).
fn tag(first: Option<&u8>) -> Option<u8> {
    first.filter(|b| **b >= 0xc0).map(|b| b & 0x3f)
}

fn check_all(data: &[u8]) {
    let _ = check(data, Kind::Certificate);
    let _ = check(data, Kind::Signature);
    let size = data.len() as u64;
    let sealed = message(Cursor::new(data), size).expect("reading from memory");
    assert_eq!(check(data, Kind::Message).is_ok(), sealed.is_ok());
    if let Ok(sealed) = sealed {
        assert_eq!(tag(sealed.recipients.first()), Some(1), "PKESK first");
        assert_eq!(tag(data.get(sealed.start as usize)), Some(18), "then SEIPD");
        assert!(sealed.recipients.len() as u64 <= sealed.start);
        assert!(sealed.start < sealed.end && sealed.end <= size);
        let mut handed = sealed.recipients;
        handed.extend_from_slice(&data[sealed.start as usize..sealed.end as usize]);
        assert!(check(&handed, Kind::Message).is_ok(), "accepted alone");
    }
}

fuzz_target!(|data: &[u8]| {
    check_all(data);
    if let Ok(binary) = dearmor(data) {
        check_all(&binary);
    }
});
