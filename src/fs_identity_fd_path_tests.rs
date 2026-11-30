//! DE: Tatsächliche Deskriptorformatierung und eigener offener Ordner.
//! EN: Actual descriptor formatting and an own open directory.
#![allow(clippy::unwrap_used)]

use super::*;
use crate::locked_owner_test_support::locked;

fn physical(state: &State) {
    locked(state);
    locked(&state.bytes);
    locked(state.bytes.expose());
    locked(&state.number);
    locked(&state.position);
    locked(&state.count);
}

#[test]
fn actual_descriptor_formatting_record_is_prelocked_and_wiped_before_unlock() {
    let state = empty_state().unwrap();
    physical(state.get());
    let root = tempfile::tempdir().unwrap();
    let file = File::open(root.path()).unwrap();
    let state = encoded(&file).unwrap();
    physical(state.get());
    assert_eq!(state.get().number, 0);
    assert!(state.get().count > 0 && state.get().count <= 10);
    let address = std::ptr::from_ref(state.get());
    let mut moved = Box::new(state);
    assert!(std::ptr::eq(address, std::ptr::from_ref(moved.get())));
    physical(moved.get());
    moved.get_mut().zeroize();
    physical(moved.get());
    assert_eq!(moved.get().count, 0);
    assert_eq!(moved.get().position, 0);
    assert!(moved.get().bytes.expose().iter().all(|&byte| byte == 0));
}

#[test]
fn actual_descriptor_path_keeps_reaching_own_directory_after_rename() {
    let root = tempfile::tempdir().unwrap();
    let old = root.path().join("public own directory");
    let renamed = root.path().join("public renamed directory");
    std::fs::create_dir(&old).unwrap();
    let file = File::open(&old).unwrap();
    let identity = Identity::of(&file).unwrap();
    let path = handle_path(&file).unwrap().unwrap();
    locked(path.expose().as_os_str().as_encoded_bytes());
    assert!(
        Identity::at_follow(path.expose())
            .unwrap()
            .matches(&identity)
    );
    std::fs::rename(&old, &renamed).unwrap();
    std::fs::create_dir(&old).unwrap();
    assert!(!Identity::at(&old).unwrap().matches(&identity));
    assert!(Identity::at(&renamed).unwrap().matches(&identity));
    assert!(
        Identity::at_follow(path.expose())
            .unwrap()
            .matches(&identity)
    );
    assert!(handle_path(&file).unwrap().is_some());
}
