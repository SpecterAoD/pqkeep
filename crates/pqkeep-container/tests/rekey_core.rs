//! RKEY-001–003: identity, authentication and KDF.
// Boolean comparisons avoid secret/container dumps on assertion failures.
#![allow(clippy::unwrap_used, clippy::manual_assert_eq)]

mod common;

use pqkeep_container::Error;
use pqkeep_container::crypto::kdf::{
    KdfParams, MAX_ITERATIONS, MAX_MEMORY_KIB, MAX_PARALLELISM, MIN_ITERATIONS, MIN_MEMORY_KIB,
};
use pqkeep_container::envelope::{KeyFile, Metadata};
use pqkeep_container::passphrase::NewPassphrase;
use pqkeep_container::test_support::fixture::{self, KEY};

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

/// Costs above the minimum, so that each component can be lowered within the bounds.
const BASE: KdfParams = KdfParams {
    memory_kib: MIN_MEMORY_KIB + 1024,
    iterations: MIN_ITERATIONS + 1,
    parallelism: 2,
};
const HIGHEST: KdfParams = KdfParams {
    memory_kib: MAX_MEMORY_KIB,
    iterations: MAX_ITERATIONS,
    parallelism: MAX_PARALLELISM,
};

/// `params` with one component replaced by the one from `other`, for each component.
fn one_replaced(params: KdfParams, other: KdfParams) -> [KdfParams; 3] {
    let (mut memory, mut iterations, mut parallelism) = (params, params, params);
    memory.memory_kib = other.memory_kib;
    iterations.iterations = other.iterations;
    parallelism.parallelism = other.parallelism;
    [memory, iterations, parallelism]
}

#[test]
fn rkey003_no_single_kdf_parameter_can_be_reduced_or_leave_the_bounds() {
    let old = fixture::new_passphrase();
    let metadata = Metadata {
        name: "Rekey".into(),
        ..Default::default()
    };
    let key = KeyFile::generate(&old, KEY, &metadata, &BASE).unwrap();
    let below = KdfParams {
        memory_kib: BASE.memory_kib - 1,
        iterations: BASE.iterations - 1,
        parallelism: BASE.parallelism - 1,
    };
    // One component below the key file, the others as high as permitted.
    for params in one_replaced(HIGHEST, below) {
        assert!(params.validate().is_ok(), "case must be within the bounds");
        let result = key.rekey(old.passphrase(), &old, Some(&params));
        let refused = matches!(
            result,
            Err(Error::InvalidInput {
                field: "kdf_downgrade"
            })
        );
        assert!(refused, "{params:?}");
    }
    let above = KdfParams {
        memory_kib: HIGHEST.memory_kib + 1,
        iterations: HIGHEST.iterations + 1,
        parallelism: HIGHEST.parallelism + 1,
    };
    for params in one_replaced(BASE, above) {
        let result = key.rekey(old.passphrase(), &old, Some(&params));
        assert!(matches!(result, Err(Error::KdfParams)), "{params:?}");
    }
}
