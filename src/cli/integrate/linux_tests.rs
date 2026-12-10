//! DE: #338 Teil 4: `write_atomic` nutzt einen eigenen Temporärnamen und lässt fremde in Ruhe.
//! EN: #338 part 4: `write_atomic` uses its own temporary name and leaves foreign ones alone.
#![allow(clippy::unwrap_used)]

use std::fs;

use super::write_atomic;

#[test]
fn a_concurrent_runs_temp_file_is_left_alone() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("a.desktop");
    // DE: Temporärdatei eines gleichzeitigen Laufs unter dem früher festen Namen.
    // EN: Temporary file of a concurrent run under the formerly fixed name.
    let other = dir.path().join(".a.desktop.pqkeep-tmp");
    fs::write(&other, b"anderer Lauf / other run").unwrap();
    write_atomic(&path, "eigen / own", 0o644).unwrap();
    assert_eq!(fs::read(&path).unwrap(), b"eigen / own");
    assert_eq!(fs::read(&other).unwrap(), b"anderer Lauf / other run");
    // DE: Kein eigener Rest. EN: No own leftover.
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
}
