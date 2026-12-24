//! RKEY-001–003: identity, authentication and KDF.
// DE: Boolean-Vergleiche verhindern Secret-/Container-Dumps bei Fehlern.
// EN: Boolean comparisons avoid secret/container dumps on assertion failures.
#![allow(clippy::unwrap_used, clippy::manual_assert_eq)]

mod common;

use common::rekey::Fixture;
use pqkeep::{Error, envelope::KeyFile};

#[test]
fn rkey001_002_all_algorithms_preserve_identity() {
    for algorithm in pqkeep::KEY_ALGORITHMS {
        let f = Fixture::new(algorithm);
        let before = f.key.to_json().unwrap();
        let changed = f.key.rekey(f.old.as_ref(), &f.new, None).unwrap();
        f.assert_identity(&changed);
        assert_eq!(changed.kdf_params(), f.key.kdf_params());
        let old: serde_json::Value = serde_json::from_str(&before).unwrap();
        let new: serde_json::Value = serde_json::from_str(&changed.to_json().unwrap()).unwrap();
        assert!(old["kdf"]["salt"] != new["kdf"]["salt"]);
        assert!(old["cipher"]["nonce"] != new["cipher"]["nonce"]);
        assert!(f.key.to_json().unwrap() == before);
        f.assert_identity(
            &KeyFile::from_json(&changed.to_json().unwrap(), &pqkeep::KEY_ALGORITHMS).unwrap(),
        );
    }
}

#[test]
fn rkey002_003_wrong_passphrase_and_tamper_fail() {
    let f = Fixture::new(pqkeep::AGE_HYBRID);
    assert!(matches!(
        f.key.rekey(f.new.as_ref(), &f.new, None),
        Err(Error::Decrypt)
    ));
    let mut json: serde_json::Value = serde_json::from_str(&f.key.to_json().unwrap()).unwrap();
    json["metadata"]["name"] = "Tampered".into();
    let damaged = KeyFile::from_json(&json.to_string(), &pqkeep::KEY_ALGORITHMS).unwrap();
    assert!(matches!(
        damaged.rekey(f.old.as_ref(), &f.new, None),
        Err(Error::Decrypt)
    ));
}

#[test]
fn rkey003_kdf_reductions_and_invalid_bounds_fail_but_upgrade_works() {
    let f = Fixture::new(pqkeep::AGE_HYBRID);
    let mut params = f.key.kdf_params();
    params.memory_kib = 0;
    assert!(matches!(
        f.key.rekey(f.old.as_ref(), &f.new, Some(&params)),
        Err(Error::KdfParams)
    ));
    params = f.key.kdf_params();
    params.iterations += 1;
    let stronger = f.key.rekey(f.old.as_ref(), &f.old, Some(&params)).unwrap();
    assert_eq!(stronger.kdf_params(), params);
    assert!(matches!(
        stronger.rekey(f.old.as_ref(), &f.new, Some(&f.key.kdf_params())),
        Err(Error::InvalidInput {
            field: "kdf_downgrade"
        })
    ));
    let changed = stronger.rekey(f.old.as_ref(), &f.new, None).unwrap();
    f.assert_identity(&changed);
}
