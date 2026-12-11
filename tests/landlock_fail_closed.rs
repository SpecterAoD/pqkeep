//! DE: Alte Linux-Kernel müssen private CLI-Arbeit vor der Schlüsselerzeugung ablehnen.
//! EN: Older Linux kernels must refuse private CLI work before key generation.
#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

#[test]
#[ignore = "Run only in the old-kernel CI job; newer runners run the full CLI suite"]
fn incomplete_landlock_abi_refuses_key_generation() {
    let dir = tempfile::tempdir().unwrap();
    let passphrase = common::random_passphrase();
    let input = format!("{}\n", passphrase.as_ref().expose_str());
    let output = "landlock-probe.key.json";
    let args = [
        "--lang",
        "en",
        "generate",
        "-a",
        "ml-kem-1024",
        "--name",
        "landlock-probe",
        "--out",
        output,
        "--passphrase-stdin",
    ];
    let (code, _, stderr) = common::pqkeep(&args, &input, dir.path());
    assert_eq!(
        code, 1,
        "runner may now support ABI V6; run the full CLI suite: {stderr}"
    );
    assert!(stderr.contains("sandbox could not be enabled"), "{stderr}");
    assert!(!dir.path().join(output).exists());
}
