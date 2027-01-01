//! The kernel must not write `memfd_secret` memory to disk: while a buffer exists, hibernation is switched off. One test per
//! file because other buffers of the process would count as well.
#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used)]

use secretrun::SecretBytes;

#[test]
fn hibernation_is_off_while_a_buffer_exists() {
    let state = || std::fs::read_to_string("/sys/power/disk").ok();
    let buffer = SecretBytes::from_slice(&[1; 32]).unwrap();
    match state() {
        Some(state) => assert!(state.contains("[disabled]"), "{state}"),
        None => println!("NOT TESTED: the kernel has no hibernation"),
    }
    drop(buffer);
}
