//! DE: Tests der Treffer-Grenzlogik des Rückstandsscanners. EN: Tests of the residue scanner's hit-boundary logic.

use super::{Hits, PAGE, Scanner, checked_read, find_starts, query_with, read_own};
use std::io;

fn inv(bytes: &[u8]) -> Vec<u8> {
    bytes.iter().map(|b| !b).collect()
}

#[test]
fn hit_spanning_the_batch_boundary_is_found_exactly_once() {
    let needle = [1u8, 2, 3, 4];
    let mut chunk = vec![0u8; 20];
    // DE: Treffer beginnt bei 14 und reicht in die Überlappung (Abschnitt = 16 Bytes).
    chunk[14..18].copy_from_slice(&needle);
    assert_eq!(find_starts(&chunk, 16, &inv(&needle)), vec![14]);
    // DE: Im nächsten Abschnitt (beginnt bei 16) liegt der Treffer vor dessen Anfang und zählt nicht erneut.
    assert_eq!(
        find_starts(&chunk[16..], 16, &inv(&needle)),
        Vec::<usize>::new()
    );
}

#[test]
fn hit_starting_in_the_overlap_belongs_to_the_next_chunk() {
    let needle = [9u8, 8, 7];
    let mut chunk = vec![0u8; 18];
    chunk[16..].copy_from_slice(&needle[..2]);
    assert_eq!(find_starts(&chunk, 16, &inv(&needle)), Vec::<usize>::new());
}

fn scanner(pattern: &[u8]) -> Scanner {
    Scanner {
        needles: vec![inv(pattern)],
        stack: (0, 0),
        buf: vec![0; 2 * PAGE],
        hits: vec![Hits::default()],
        tail: Vec::new(),
        tail_end: 0,
        tail_locked: false,
    }
}

#[test]
fn partial_region_read_is_an_error() {
    let mut scan = scanner(&[0x91; 16]);
    let result = scan.region_with(
        PAGE,
        1,
        |_, buf| {
            buf[..8].fill(0x91);
            Err(io::Error::other("short read"))
        },
        |_, _, pages| Ok(vec![false; pages]),
    );
    assert!(result.is_err(), "incomplete scan must fail");
    assert!(scan.buf.iter().all(|byte| *byte == 0));
}

#[test]
fn short_windows_read_is_an_error_and_wipes_partial_data() {
    let mut buf = [0u8; 16];
    let result = checked_read(&mut buf, |chunk| {
        chunk[..8].fill(0x91);
        Ok(8)
    });
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
    assert_eq!(buf, [0; 16]);
}

#[test]
fn failed_windows_read_keeps_os_error_and_wipes_partial_data() {
    let mut buf = [0u8; 16];
    let error = io::Error::from_raw_os_error(5);
    let result = checked_read(&mut buf, |chunk| {
        chunk[..8].fill(0x91);
        Err(error)
    });
    assert_eq!(result.unwrap_err().raw_os_error(), Some(5));
    assert_eq!(buf, [0; 16]);
}

#[test]
fn unreadable_address_reports_the_os_error() {
    // DE: Adresse 0 ist in keinem Windows-Prozess eingeblendet; der echte OS-Fehler muss erhalten bleiben.
    // EN: Address 0 is never mapped in a Windows process; the real OS error must be preserved.
    let mut buf = [0x5au8; 16];
    let error = read_own(0, &mut buf).unwrap_err();
    assert!(error.raw_os_error().is_some(), "OS error lost: {error}");
    assert_eq!(buf, [0; 16]);
}

#[test]
fn missing_page_flags_are_an_error() {
    let mut scan = scanner(&[0x91; 16]);
    let result = scan.region_with(
        PAGE,
        1,
        |_, buf| {
            buf.fill(0x91);
            Ok(())
        },
        |_, _, _| Ok(Vec::new()),
    );
    assert!(result.is_err(), "incomplete classification must fail");
    assert!(scan.buf.iter().all(|byte| *byte == 0));
}

#[test]
fn failed_next_region_clears_the_previous_overlap() {
    let mut scan = scanner(&[0x91; 16]);
    scan.region_with(
        PAGE,
        1,
        |_, buf| {
            buf.fill(0x91);
            Ok(())
        },
        |_, _, pages| Ok(vec![false; pages]),
    )
    .unwrap();
    assert_ne!(scan.tail.len(), 0);
    let result = scan.region_with(
        2 * PAGE,
        1,
        |_, _| Err(io::Error::other("later read failed")),
        |_, _, pages| Ok(vec![false; pages]),
    );
    assert!(result.is_err());
    assert_eq!(scan.tail.len(), 0);
    assert_eq!(scan.tail_end, 0);
    assert!(scan.buf.iter().all(|byte| *byte == 0));
}

#[test]
fn count_only_scan_does_not_need_lock_metadata() {
    let mut data = vec![0; PAGE];
    data[8..24].fill(0x91);
    let mut scan = scanner(&[0x91; 16]);
    scan.region_count_only_with(PAGE, 1, |at, buf| {
        buf.copy_from_slice(&data[at - PAGE..at - PAGE + buf.len()]);
        Ok(())
    })
    .unwrap();
    assert_eq!(
        scan.hits[0].open + scan.hits[0].locked + scan.hits[0].stack,
        1
    );

    let mut classified = scanner(&[0x91; 16]);
    let result = classified.region_with(
        PAGE,
        1,
        |at, buf| {
            buf.copy_from_slice(&data[at - PAGE..at - PAGE + buf.len()]);
            Ok(())
        },
        |_, _, _| Err(io::Error::other("working-set metadata unavailable")),
    );
    assert!(
        result.is_err(),
        "classified scan must fail without lock metadata"
    );
}

#[test]
fn failed_region_query_is_an_error() {
    let result = query_with(PAGE, |_, _| 0);
    assert!(result.is_err(), "incomplete query must fail");
}

#[test]
fn adjacent_regions_preserve_cross_boundary_match() {
    let mut data = vec![0u8; 2 * PAGE];
    data[PAGE - 8..PAGE + 8].copy_from_slice(b"unique-crossedge");
    let pattern = &data[PAGE - 8..PAGE + 8];
    let mut scan = scanner(pattern);
    for (base, locked) in [(0, true), (PAGE, false)] {
        scan.region_with(
            base,
            1,
            |at, buf| {
                buf.copy_from_slice(&data[at..at + buf.len()]);
                Ok(())
            },
            |_, _, pages| Ok(vec![locked; pages]),
        )
        .unwrap();
    }
    assert_eq!(scan.hits[0].open, 1, "cross-region match must be open");
}

#[test]
fn cross_boundary_stack_bytes_do_not_exempt_open_memory() {
    let mut data = vec![0u8; 2 * PAGE];
    data[PAGE - 8..PAGE + 8].copy_from_slice(b"unique-crossedge");
    for stack in [(PAGE - 8, PAGE), (PAGE, PAGE + 8)] {
        let mut scan = scanner(&data[PAGE - 8..PAGE + 8]);
        scan.stack = stack;
        for base in [0, PAGE] {
            scan.region_with(
                base,
                1,
                |at, buf| {
                    buf.copy_from_slice(&data[at..at + buf.len()]);
                    Ok(())
                },
                |_, _, pages| Ok(vec![false; pages]),
            )
            .unwrap();
        }
        assert_eq!(scan.hits[0].open, 1);
        assert_eq!(scan.hits[0].stack, 0);
    }
}

#[test]
fn overlap_capture_uses_the_last_read_and_classification() {
    let mut scan = scanner(&[0x91; 16]);
    let mut reads = 0;
    let mut queries = 0;
    scan.region_with(
        PAGE,
        1,
        |_, buf| {
            reads += 1;
            buf.fill(0);
            Ok(())
        },
        |_, _, pages| {
            queries += 1;
            Ok(vec![true; pages])
        },
    )
    .unwrap();
    assert_eq!(reads, 1);
    assert_eq!(queries, 1);
    assert_eq!(scan.tail.len(), 15);
    assert!(scan.tail_locked);
}
