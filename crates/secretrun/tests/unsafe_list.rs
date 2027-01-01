//! `UNSAFE.md` lists every file with `unsafe` and its count, so that a new place is not added without a reason and a test.

#![allow(clippy::unwrap_used)]

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

const KINDS: [&str; 6] = [
    "unsafe {",
    "unsafe impl",
    "unsafe fn",
    "unsafe trait",
    "unsafe extern",
    "unsafe(",
];

fn count(dir: &Path, root: &Path, found: &mut BTreeMap<String, usize>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            count(&path, root, found);
        } else if !path.to_string_lossy().ends_with("_tests.rs") {
            let text = fs::read_to_string(&path).unwrap();
            let code = text.lines().filter(|l| !l.trim_start().starts_with("//"));
            let places: usize = code
                .map(|l| KINDS.map(|k| l.matches(k).count()).iter().sum::<usize>())
                .sum();
            if places > 0 {
                let name = path.strip_prefix(root).unwrap().to_string_lossy();
                found.insert(name.replace('\\', "/"), places);
            }
        }
    }
}

#[test]
fn every_unsafe_place_is_listed() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut found = BTreeMap::new();
    count(&root.join("src"), root, &mut found);
    let list = fs::read_to_string(root.join("UNSAFE.md")).unwrap();
    let listed: BTreeMap<String, usize> = list
        .lines()
        .filter_map(|line| line.strip_prefix("| `"))
        .map(|row| {
            let (file, rest) = row.split_once("` | ").unwrap();
            (
                file.to_owned(),
                rest.split_once(' ').unwrap().0.parse().unwrap(),
            )
        })
        .collect();
    assert_eq!(found, listed);
}
