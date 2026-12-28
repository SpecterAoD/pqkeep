//! Key file parser with arbitrary input: never panic, only `Ok` or `Err`.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pqkeep_cli::envelope::KeyFile;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    if let Ok(key) = KeyFile::from_json(&text, &pqkeep_cli::KEY_ALGORITHMS) {
        // Valid files must re-serialise losslessly.
        let again = key.to_json().expect("serialise");
        let back = KeyFile::from_json(&again, &pqkeep_cli::KEY_ALGORITHMS).expect("reparse");
        assert_eq!(back.key_id(), key.key_id());
        assert_eq!(back, key);
        assert_eq!(back.to_json().expect("serialise again"), again);
    }
});
