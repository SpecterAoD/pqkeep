//! DE: Fehlende oder teilweise Sandbox verbietet die private Operation.
//! EN: Missing or partial sandbox protection rejects the private operation.
#![allow(clippy::unwrap_used)]

use super::{CliAccess, Profile, SandboxReport, Status, apply_with};

#[test]
fn partial_landlock_refuses_before_seccomp_installation() {
    let mut installed = false;
    let result = apply_with(
        &Profile::Cli(CliAccess::default()),
        |_| Ok(Status::Partial),
        |_| {
            installed = true;
            Ok(Status::Full)
        },
    );
    assert!(result.is_err(), "partial Landlock must fail closed");
    assert!(
        !installed,
        "seccomp must not mask a partial Landlock result"
    );
}

#[test]
fn unsupported_landlock_refuses_and_full_layers_pass() {
    assert!(
        apply_with(
            &Profile::Cli(CliAccess::default()),
            |_| Ok(Status::Unsupported),
            |_| Ok(Status::Full)
        )
        .is_err()
    );
    let report = apply_with(
        &Profile::Cli(CliAccess::default()),
        |_| Ok(Status::Full),
        |_| Ok(Status::Full),
    )
    .unwrap();
    assert_eq!(
        report,
        SandboxReport {
            landlock: Status::Full,
            seccomp: Status::Full
        }
    );
}
