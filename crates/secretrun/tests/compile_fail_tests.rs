//! Compile-fail checks for the public API.
#![cfg(target_os = "linux")]

#[test]
#[ignore = "diagnostic snapshots run in the dedicated stable CI step (Ubuntu x86_64)"]
fn plain_return_contract() {
    let cases = trybuild::TestCases::new();
    cases.compile_fail("tests/ui/plain_rejects_vec.rs");
    cases.compile_fail("tests/ui/plain_rejects_slice.rs");
    cases.compile_fail("tests/ui/plain_rejects_box.rs");
    cases.compile_fail("tests/ui/plain_rejects_pointer.rs");
    cases.compile_fail("tests/ui/plain_rejects_array.rs");
    cases.compile_fail("tests/ui/plain_rejects_number.rs");
}

#[test]
#[ignore = "diagnostic snapshots run in the dedicated stable CI step (Ubuntu x86_64)"]
fn input_contract() {
    let cases = trybuild::TestCases::new();
    cases.compile_fail("tests/ui/input_rejects_captured_key.rs");
    cases.compile_fail("tests/ui/input_rejects_slice.rs");
    cases.compile_fail("tests/ui/input_rejects_vec.rs");
}

#[test]
#[ignore = "diagnostic snapshots run in the dedicated stable CI step (Ubuntu x86_64)"]
fn secret_type_contracts() {
    let cases = trybuild::TestCases::new();
    cases.compile_fail("tests/ui/secret_bytes_debug.rs");
    cases.compile_fail("tests/ui/secret_bytes_clone.rs");
}
