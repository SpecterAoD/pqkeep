#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::message;

#[test]
fn message_names_the_limit_and_every_remedy() {
    let text = message();
    assert!(text.starts_with("secret memory"), "{text}");
    for part in [
        "cap_ipc_lock+p",
        "MiB",
        "LimitMEMLOCK",
        "--allow-without-secretmem",
    ] {
        assert!(text.contains(part), "{part}: {text}");
    }
}
