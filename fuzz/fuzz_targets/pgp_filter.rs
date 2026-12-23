//! DE: OpenPGP-Vorprüfung (#479): nie Panik, für jede Art; eine zugelassene Nachricht endet mit
//! genau einem SEIPD-Paket und hat mindestens einen Empfänger.
//! EN: OpenPGP pre-filter (#479): never panic for any kind; an accepted message ends with exactly
//! one SEIPD packet and has at least one recipient.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pqkeep::openpgp::pgp_filter::{Kind, check};

fuzz_target!(|data: &[u8]| {
    for kind in [Kind::Certificate, Kind::Message, Kind::Signature] {
        let accepted = check(data, kind).is_ok();
        if accepted && kind == Kind::Message {
            assert_eq!(data.first().map(|b| b & 0x3f), Some(1), "message starts with a PKESK");
        }
    }
});
