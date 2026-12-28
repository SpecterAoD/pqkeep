//! OpenPGP armor and pre-filter (#479): never panic for any kind of data. The check of the file start that
//! decryption uses must decide exactly like the check of the whole message.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pqkeep_cli::openpgp::dearmor;
use pqkeep_cli::openpgp::pgp_filter::{Kind, check, check_message_prefix};

fn check_all(data: &[u8]) {
    let _ = check(data, Kind::Certificate);
    let _ = check(data, Kind::Signature);
    let message = check(data, Kind::Message).is_ok();
    let prefix = check_message_prefix(data, data.len() as u64).is_ok();
    assert_eq!(message, prefix, "both message checks agree");
    if message {
        assert_eq!(
            data.first().map(|b| b & 0x3f),
            Some(1),
            "message starts with a PKESK"
        );
    }
}

fuzz_target!(|data: &[u8]| {
    check_all(data);
    if let Ok(binary) = dearmor(data) {
        check_all(&binary);
    }
});
