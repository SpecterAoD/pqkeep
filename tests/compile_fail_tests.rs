//! DE: Compilerprüfungen für die öffentliche API. EN: Compile-fail checks for the public API.

#[test]
#[ignore = "diagnostic snapshots run in the dedicated stable CI step (Ubuntu x86_64)"]
fn secret_type_contracts() {
    let cases = trybuild::TestCases::new();
    cases.compile_fail("tests/ui/secret_bytes_debug.rs");
    cases.compile_fail("tests/ui/secret_bytes_clone.rs");
    cases.compile_fail("tests/ui/passphrase_not_strong.rs");
    cases.compile_fail("tests/ui/passphrase_not_marked.rs");
}
