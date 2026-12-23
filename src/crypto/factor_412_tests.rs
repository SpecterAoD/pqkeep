//! DE: #412: Eine mit ausdrücklicher Freigabe angelegte Faktordatei auf einem Datenträger ohne wirksame Rechte
//! bleibt mit derselben Freigabe verwendbar, ohne Freigabe nicht (Codex-Fund zu PR #458).
//! EN: #412: A factor file created with explicit opt-in on a medium without effective permissions stays usable
//! with the same opt-in and is refused without it (Codex finding on PR #458).
#![allow(clippy::unwrap_used)]

use crate::{Error, crypto::factor::Factor};
use std::os::unix::fs::PermissionsExt;

#[test]
fn factor_with_open_permissions_is_readable_only_with_explicit_opt_in() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("usb.factor");
    Factor::create(&path).unwrap();
    // DE: Wie FAT mit fmask=022: Gruppe und andere dürfen lesen; `chmod` wirkt dort nicht.
    // EN: Like FAT with fmask=022: group and others may read; `chmod` has no effect there.
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let refused = Factor::read(&path).err();
    assert_eq!(
        refused,
        Some(Error::InvalidInput {
            field: "factor_permissions"
        })
    );
    assert!(!crate::io::allow_unprotected_target(true));
    let consented = Factor::read(&path);
    assert!(crate::io::allow_unprotected_target(false));
    assert!(
        consented.is_ok(),
        "a consented factor file must stay usable"
    );
    assert!(Factor::read(&path).is_err(), "the opt-in must not persist");
}
