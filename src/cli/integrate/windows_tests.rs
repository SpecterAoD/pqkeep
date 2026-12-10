//! DE: #338 Teil 4: Das Manifest wird über einen eigenen Temporärnamen geschrieben; fremde
//! Temporärdateien bleiben unberührt. EN: #338 part 4: the manifest is written via its own temporary
//! name; foreign temporary files stay untouched.
#![allow(clippy::unwrap_used)]

use std::fs;

use super::write_unique;

#[test]
fn a_concurrent_runs_temp_file_is_left_alone() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("integration.json");
    // DE: Temporärdatei eines gleichzeitigen Laufs unter dem früher festen Namen.
    // EN: Temporary file of a concurrent run under the formerly fixed name.
    let other = dir.path().join("integration.json.pqkeep-tmp");
    fs::write(&other, b"anderer Lauf / other run").unwrap();
    write_unique(&path, b"eigen / own").unwrap();
    assert_eq!(fs::read(&path).unwrap(), b"eigen / own");
    assert_eq!(fs::read(&other).unwrap(), b"anderer Lauf / other run");
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
}
