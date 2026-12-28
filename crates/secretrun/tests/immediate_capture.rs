//! One caller-saved synthetic register at a leaf return and, separately, after a run bridge.
//! No claim about all registers, retired stack windows, crypto, or pre-epilogue state.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common {
    pub mod allocator;
    pub mod locked;
}
#[path = "common/capture_leaf.rs"]
mod capture_leaf;

use secretrun::{Limits, Public, SecretBytes, run};
use std::io::Read;

/// This bridge makes the public-run boundary distinct from the synthetic leaf boundary.
unsafe extern "C" fn public_run(input: *const u8, _: *mut u8, mode: usize) {
    if mode == 3 {
        // SAFETY: same pointer contract and return bridge as the measured run path.
        unsafe { capture_leaf::operation(input, std::ptr::null_mut(), 0) };
        return;
    }
    run(
        Limits::kib(128, 128),
        Public((input, mode)),
        |Public((input, mode))| {
            // SAFETY: the instrument owns a live 16-byte inverted input throughout this call.
            unsafe { capture_leaf::operation(input, std::ptr::null_mut(), mode) };
        },
    )
    .expect("public run must succeed");
}

fn sample(operation: capture_leaf::Operation, mode: usize) -> (bool, bool, bool, bool) {
    let mut inverted = [0u8; 16];
    std::fs::File::open("/dev/urandom")
        .unwrap()
        .read_exact(&mut inverted)
        .unwrap();
    // Every decoded byte is nonzero, making partial and omitted wipes observable.
    for byte in &mut inverted {
        if *byte == 0xff {
            *byte = 0xfe;
        }
    }
    let mut output = SecretBytes::zeroed(32).unwrap();
    common::locked::locked(output.expose());
    // SAFETY: independent assembly obeys the ABI, reads 16 inverted bytes and writes exactly
    // 32 bytes into locked owned output. The leaf never stores the decoded pattern elsewhere.
    unsafe {
        capture_leaf::capture(
            inverted.as_ptr(),
            output.expose_mut().as_mut_ptr(),
            mode,
            operation,
        );
    };
    let Public(result) = run(
        Limits::kib(128, 128),
        (&output, Public(&inverted)),
        |(output, Public(inverted))| {
            let bytes = output.expose();
            Public([
                bytes[..16]
                    .iter()
                    .zip(inverted)
                    .all(|(byte, expected)| !byte == *expected),
                bytes[..16].iter().all(|byte| *byte == 0),
                bytes[16..].iter().all(|byte| *byte == 0),
                bytes[..8]
                    .iter()
                    .zip(&inverted[8..])
                    .all(|(byte, expected)| !byte == *expected)
                    && bytes[8..16].iter().all(|byte| *byte == 0),
            ])
        },
    )
    .unwrap();
    (result[0], result[1], result[2], result[3])
}

#[test]
fn immediate_leaf_capture_detects_omitted_and_partial_wipes_that_delay_hides() {
    let test = "immediate_leaf_capture_detects_omitted_and_partial_wipes_that_delay_hides";
    if std::env::var_os("SECRETRUN_CAPTURE_LEAF").is_none() {
        isolated_test(test, "SECRETRUN_CAPTURE_LEAF");
        return;
    }
    assert_eq!(
        sample(capture_leaf::operation, 0),
        (true, false, true, false),
        "missing-wipe positive control"
    );
    assert_eq!(
        sample(capture_leaf::operation, 2),
        (false, false, true, true),
        "partial-wipe positive control"
    );
    assert_eq!(
        sample(capture_leaf::operation, 1),
        (false, true, true, false),
        "full wipe"
    );
}

#[test]
fn a_single_vector_register_is_observed_after_the_run_bridge_returns() {
    let test = "a_single_vector_register_is_observed_after_the_run_bridge_returns";
    if std::env::var_os("SECRETRUN_CAPTURE_PUBLIC").is_none() {
        isolated_test(test, "SECRETRUN_CAPTURE_PUBLIC");
        return;
    }
    // Direct leaf uses the same capture address and width; public_run includes its Rust
    // bridge epilogue. This does not claim to observe the instant before that epilogue.
    assert_eq!(
        sample(capture_leaf::operation, 0),
        (true, false, true, false),
        "direct control"
    );
    assert_eq!(
        sample(public_run, 3),
        (true, false, true, false),
        "bridge-matched direct control"
    );
    assert_eq!(
        sample(public_run, 0),
        (false, true, true, false),
        "run-bridge-return observation"
    );
}

#[test]
fn cleanliness_verdict_rejects_missing_and_partial_wipes() {
    let test = "cleanliness_verdict_rejects_missing_and_partial_wipes";
    if let Ok(mode) = std::env::var("SECRETRUN_CAPTURE_VERDICT") {
        let observed = sample(capture_leaf::operation, mode.parse().unwrap());
        assert!(observed.1, "capture observed residual bytes");
        return;
    }
    for (mode, succeeds) in [("0", false), ("2", false), ("1", true)] {
        let output = child_output(test, "SECRETRUN_CAPTURE_VERDICT", mode);
        assert_eq!(output.status.success(), succeeds, "fixture mode {mode}");
        if succeeds {
            assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
        } else {
            assert_eq!(output.status.code(), Some(101));
            assert!(
                String::from_utf8_lossy(&output.stdout).contains("capture observed residual bytes")
            );
        }
    }
}

fn isolated_test(name: &str, marker: &str) {
    let output = child_output(name, marker, "1");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
}

fn child_output(name: &str, marker: &str, value: &str) -> std::process::Output {
    use std::time::{Duration, Instant};
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", name, "--test-threads=1"])
        .env(marker, value)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if child.try_wait().unwrap().is_some() {
            return child.wait_with_output().unwrap();
        }
        if Instant::now() >= deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("capture child timed out");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}
