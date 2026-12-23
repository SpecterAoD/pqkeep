//! Known-answer tests with published reference values (see tests/kat/README.md).

// DE: Tests dürfen unwrap/expect nutzen (auch in Hilfsfunktionen); Produktionscode nicht.
// EN: Tests may use unwrap/expect (also in helpers); production code may not.
#![allow(clippy::unwrap_used, clippy::expect_used)]

/// DE: Argon2id über die öffentliche `derive()` mit unseren Mindestparametern.
/// Referenzwerte aus der C-Referenzimplementierung der Argon2-Autoren
/// (argon2-cffi 25.1.0 / argon2-cffi-bindings 26.1.0), siehe tests/kat/README.md.
/// EN: Argon2id via the public `derive()` with our minimum parameters.
/// Reference values from the Argon2 authors' C reference implementation
/// (argon2-cffi 25.1.0 / argon2-cffi-bindings 26.1.0), see tests/kat/README.md.
#[test]
fn argon2id_reference_vectors_via_public_api() {
    use pqkeep::crypto::kdf::{self, KdfParams};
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
        let key = kdf::derive(&[0x01; 32], &[0x02; 32], &params).unwrap();
        assert_eq!(hex::encode(key.expose()), expected, "p = {parallelism}");
    }
}
