//! Known-answer tests with published reference values (see kat/README.md).

// Tests may use unwrap/expect (also in helpers); production code may not.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[global_allocator]
static ALLOCATOR: secretrun::SecretAlloc = secretrun::SecretAlloc::system();

/// Argon2id via the public `derive()` with our minimum parameters.
/// Reference values from the Argon2 authors' C reference implementation
/// (argon2-cffi 25.1.0 / argon2-cffi-bindings 26.1.0), see kat/README.md.
#[test]
fn argon2id_reference_vectors_via_public_api() {
    use pqkeep_container::crypto::SecretBytes;
    use pqkeep_container::crypto::kdf::{self, KdfParams};
    let cases = [
        (
            1,
            "da7f5946ce245087b21ce1e42135edbea81e4f3e8c5bec552a929fb10cd5ceb0",
        ),
        (
            4,
            "6904f1422410f8360c6538300210a2868f5e80cd88606ec7d6e7e93b49983cea",
        ),
    ];
    for (parallelism, expected) in cases {
        let params = KdfParams {
            memory_kib: kdf::MIN_MEMORY_KIB,
            iterations: kdf::MIN_ITERATIONS,
            parallelism,
        };
        let key = kdf::derive(
            // test-secret: kat: passphrase of the reference values, see kat/README.md
            &SecretBytes::from_slice(&[0x01; 32]).unwrap(),
            &[0x02; 32],
            &params,
        )
        .unwrap();
        assert_eq!(hex::encode(key.expose()), expected, "p = {parallelism}");
    }
}

/// The largest profile (1 GiB) fits into the locked region. Reference value: C library libargon2, see kat/README.md.
#[test]
fn hardened_profile_matches_the_c_reference() {
    use pqkeep_container::crypto::SecretBytes;
    use pqkeep_container::crypto::kdf::{self, KdfProfile};
    let key = kdf::derive(
        // test-secret: kat: passphrase of the reference values, see kat/README.md
        &SecretBytes::from_slice(&[0x01; 32]).unwrap(),
        &[0x02; 32],
        &KdfProfile::Hardened.params(),
    )
    .unwrap();
    assert_eq!(
        hex::encode(key.expose()),
        "78fbadec626efd6aa1b284594872a59e3342d1a3404882e4515241582542a8b8"
    );
}
