//! Temporary outputs: an existing target is refused at once, cleanup never touches published data.
#![allow(clippy::unwrap_used)]

use std::fs::{self, File};

use super::TempOutput;
use super::output_guard::{Guard, cleanup};
use crate::fs_identity::Identity;

#[test]
fn an_existing_target_is_refused_before_anything_is_written() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("out");
    fs::write(&target, b"existing").unwrap();
    let refused = crate::Error::Io(std::io::ErrorKind::AlreadyExists);
    assert_eq!(TempOutput::file(&target).err(), Some(refused));
    assert_eq!(fs::read(&target).unwrap(), b"existing");
}

/// Failure after publishing: our object under the target name keeps its content. Under neither name
/// it was moved away and is emptied.
#[test]
fn cleanup_keeps_a_published_object_and_empties_a_moved_one() {
    for (name, left) in [("target", &b"plaintext"[..]), ("moved", b"")] {
        let dir = tempfile::tempdir().unwrap();
        let (temp, now) = (dir.path().join("temp"), dir.path().join(name));
        fs::write(&temp, b"plaintext").unwrap();
        let handle = File::options().write(true).open(&temp).unwrap();
        let id = Identity::of(&handle).unwrap();
        fs::rename(&temp, &now).unwrap();
        cleanup(&temp, &dir.path().join("target"), &Guard { handle, id });
        assert_eq!(fs::read(&now).unwrap(), left, "{name}");
    }
}
