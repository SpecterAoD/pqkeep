#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;

use super::*;

const RANDOM: &str = "abcdefghijklmnopqrstuvwxyz.pqkf";

#[test]
fn random_shape_is_recognised_by_path() {
    assert!(is_random_path(&Path::new("x").join(RANDOM)));
    assert!(!is_random_path(Path::new("x/brief.txt.pqkf")));
}
