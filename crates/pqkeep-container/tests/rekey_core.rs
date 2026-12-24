//! RKEY-001–003: identity, authentication and KDF.
// DE: Boolean-Vergleiche verhindern Secret-/Container-Dumps bei Fehlern.
// EN: Boolean comparisons avoid secret/container dumps on assertion failures.
#![allow(clippy::unwrap_used, clippy::manual_assert_eq)]

mod common;

use pqkeep_container::passphrase::NewPassphrase;
use pqkeep_container::test_support::fixture::KEY;
use pqkeep_container::{Error, envelope::KeyFile};

#[test]
fn rkey001_002_rekey_preserves_identity() {
    common::rekey_fixture().assert_rekey_keeps_identity(&[KEY]);
}

#[test]
fn rkey002_003_wrong_passphrase_and_tamper_fail() {
    let f = common::rekey_fixture();
    assert!(matches!(
        f.key.rekey(f.new.passphrase(), &f.new, None),
        Err(Error::Decrypt)
    ));
    let mut json: serde_json::Value = serde_json::from_str(&f.key.to_json().unwrap()).unwrap();
    json["metadata"]["name"] = "Tampered".into();
    let damaged = KeyFile::from_json(&json.to_string(), &[KEY]).unwrap();
    assert!(matches!(
        damaged.rekey(f.old.passphrase(), &f.new, None),
        Err(Error::Decrypt)
    ));
}

#[test]
fn rkey003_kdf_reductions_and_invalid_bounds_fail_but_upgrade_works() {
    let f = common::rekey_fixture();
    let mut params = f.key.kdf_params();
    params.memory_kib = 0;
    assert!(matches!(
        f.key.rekey(f.old.passphrase(), &f.new, Some(&params)),
        Err(Error::KdfParams)
    ));
    params = f.key.kdf_params();
    params.iterations += 1;
    let stronger = f
        .key
        .rekey(f.old.passphrase(), &f.old, Some(&params))
        .unwrap();
    assert_eq!(stronger.kdf_params(), params);
    assert!(matches!(
        stronger.rekey(f.old.passphrase(), &f.new, Some(&f.key.kdf_params())),
        Err(Error::InvalidInput {
            field: "kdf_downgrade"
        })
    ));
    let changed = stronger.rekey(f.old.passphrase(), &f.new, None).unwrap();
    f.assert_identity(&changed);
}
