//! DE: Nur echte Linux-Guard-Marker werden ausgeschlossen. EN: Only true Linux guard markers are excluded.

use super::super::Region;
use super::{GUARD_BIT, without_guard_pages};
use std::io;

fn region() -> Region {
    Region {
        name: "[anon]".into(),
        start: 0,
        end: 4 * 4096,
        locked_kb: 0,
    }
}

#[test]
fn marked_guard_splits_an_otherwise_writable_region() {
    let segments = without_guard_pages(vec![region()], 4096, |_, buf| {
        buf[8..16].copy_from_slice(&GUARD_BIT.to_ne_bytes());
        Ok(())
    })
    .unwrap();
    assert_eq!(segments.len(), 2);
    assert_eq!((segments[0].start, segments[0].end), (0, 4096));
    assert_eq!((segments[1].start, segments[1].end), (8192, 4 * 4096));
}

#[test]
fn unmarked_pages_remain_in_scope() {
    let segments = without_guard_pages(vec![region()], 4096, |_, _| Ok(())).unwrap();
    assert_eq!(segments.len(), 1);
    assert_eq!((segments[0].start, segments[0].end), (0, 4 * 4096));
}

#[test]
fn pagemap_read_failure_invalidates_measurement() {
    let error = without_guard_pages(vec![region()], 4096, |_, _| {
        Err(io::Error::other("short pagemap read"))
    })
    .err()
    .unwrap();
    assert_eq!(error.kind(), io::ErrorKind::Other);
}
