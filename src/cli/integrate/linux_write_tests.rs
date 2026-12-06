//! DE: Parallele Schreiber dürfen nur vollständige Dateien veröffentlichen.
//! EN: Concurrent writers must publish only complete files.
#![allow(clippy::unwrap_used)]
use super::{backup, write_atomic};
use std::{fs, sync::Barrier};

#[test]
fn independent_writes_and_backup_reservations() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("uca.xml");
    fs::write(&path, "initial").unwrap();
    let barrier = Barrier::new(4);
    let docs: Vec<_> = (1..=4).map(|n| n.to_string().repeat(8192)).collect();
    std::thread::scope(|scope| {
        let jobs: Vec<_> = docs
            .iter()
            .map(|doc| {
                scope.spawn(|| {
                    barrier.wait();
                    let (copy, _) = backup(&path, "backup").unwrap();
                    write_atomic(&path, doc, 0o600).unwrap();
                    copy
                })
            })
            .collect();
        let copies: std::collections::HashSet<_> =
            jobs.into_iter().map(|j| j.join().unwrap()).collect();
        assert_eq!(copies.len(), 4);
        for copy in copies {
            let data = fs::read_to_string(copy).unwrap();
            assert!(data == "initial" || docs.contains(&data));
        }
    });
    assert!(docs.contains(&fs::read_to_string(path).unwrap()));
}
