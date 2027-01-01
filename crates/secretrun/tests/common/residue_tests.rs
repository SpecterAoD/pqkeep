//! Negative and boundary tests for the Linux residue measurement.

use super::{Region, inverted, scan_regions};
use std::io;

#[test]
fn zero_byte_process_read_is_incomplete() {
    let file = std::fs::File::open("/dev/null").unwrap();
    let mut buf = [0u8; 16];
    let error = super::linux_read::read_mem_exact(&file, 0, &mut buf).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
}

#[test]
fn snapshot_is_retried_after_its_own_buffer_moves() {
    let mut reads = 0;
    let text = super::linux_read::stable_snapshot(|buffer| {
        reads += 1;
        if reads == 1 {
            buffer.extend(std::iter::repeat_n('x', buffer.capacity() + 1));
        } else {
            buffer.push_str("stable");
        }
    });
    assert_eq!(reads, 2);
    assert_eq!(text, "stable");
}

#[test]
fn snapshot_is_retried_after_a_merge_between_two_reads() {
    const MERGED: &str =
        "1000-4000 ---p 00000000 00:00 0\nSize: 12 kB\n1000-6000 rw-p 00000000 00:00 0\n";
    const WHOLE: &str =
        "1000-6000 rw-p 00000000 00:00 0\nSize: 20 kB\n6000-7000 r--p 00000000 00:00 0\n";
    let mut reads = 0;
    let text = super::linux_read::stable_snapshot(|buffer| {
        reads += 1;
        buffer.push_str(if reads == 1 { MERGED } else { WHOLE });
    });
    assert_eq!((reads, text.as_str()), (2, WHOLE));
    let never_whole = || super::linux_read::stable_snapshot(|buffer| buffer.push_str(MERGED));
    assert!(std::panic::catch_unwind(never_whole).is_err());
}

#[test]
fn vanished_mapping_requires_a_new_complete_scan() {
    let mut scans = 0;
    let result = super::linux_read::retry_vanished(|| {
        scans += 1;
        if scans == 1 {
            (Err(io::Error::other("VMA vanished")), true)
        } else {
            (Ok(7), false)
        }
    });
    assert_eq!(result.unwrap(), 7);
    assert_eq!(scans, 2);
}

#[test]
fn mapped_or_repeated_read_errors_still_fail() {
    let mut scans = 0;
    let error = super::linux_read::retry_vanished::<()>(|| {
        scans += 1;
        (Err(io::Error::other("unreadable mapped page")), false)
    });
    assert!(error.is_err());
    assert_eq!(scans, 1);

    let error = super::linux_read::retry_vanished::<()>(|| {
        scans += 1;
        (Err(io::Error::other("unstable mappings")), true)
    });
    assert!(error.is_err());
    assert_eq!(scans, 4);
}

#[test]
fn maps_check_distinguishes_live_and_unmapped_ranges() {
    let marker = 0u8;
    let live = (&raw const marker) as u64;
    assert!(!super::linux_read::partly_unmapped(live, live + 1).unwrap());
    assert!(super::linux_read::partly_unmapped(u64::MAX - 1, u64::MAX).unwrap());
    // The start is still mapped, a later part is not.
    assert!(super::linux_read::partly_unmapped(live, u64::MAX).unwrap());
}

fn region(start: u64, end: u64, locked_kb: u64) -> Region {
    Region {
        name: "[test]".into(),
        start,
        end,
        locked_kb,
    }
}

#[test]
fn incomplete_read_invalidates_measurement() {
    let regions = [region(0, 64, 0)];
    let pattern = inverted(&[0x91; 16]);
    let result = scan_regions(&regions, &[&pattern], |_, buf| {
        buf[..8].fill(0x91);
        Err(io::Error::new(io::ErrorKind::UnexpectedEof, "short read"))
    });
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
}

#[test]
fn adjacent_regions_preserve_cross_boundary_match_and_lock_state() {
    let data = std::array::from_fn::<_, 64, _>(|i| i as u8);
    let regions = [region(0, 32, 4), region(32, 64, 0)];
    let pattern = inverted(&data[24..40]);
    let hits = scan_regions(&regions, &[&pattern], |at, buf| {
        buf.copy_from_slice(&data[at as usize..at as usize + buf.len()]);
        Ok(())
    })
    .unwrap();
    assert!(
        hits[0].open >= 1,
        "cross-region match must be counted as open"
    );
}

#[test]
fn separated_regions_do_not_form_a_match() {
    let data = std::array::from_fn::<_, 64, _>(|i| i as u8);
    let regions = [region(0, 32, 0), region(40, 64, 0)];
    let joined = data[24..32]
        .iter()
        .chain(&data[40..48])
        .copied()
        .collect::<Vec<_>>();
    let pattern = inverted(&joined);
    let hits = scan_regions(&regions, &[&pattern], |at, buf| {
        buf.copy_from_slice(&data[at as usize..at as usize + buf.len()]);
        Ok(())
    })
    .unwrap();
    assert_eq!(hits[0].open, 0);
}

#[test]
fn match_across_three_regions_keeps_its_open_start() {
    let data = std::array::from_fn::<_, 24, _>(|i| i as u8);
    let regions = [region(0, 8, 0), region(8, 16, 4), region(16, 24, 4)];
    let pattern = inverted(&data[7..17]);
    let hits = scan_regions(&regions, &[&pattern], |at, buf| {
        buf.copy_from_slice(&data[at as usize..at as usize + buf.len()]);
        Ok(())
    })
    .unwrap();
    assert_eq!(hits[0].open, 1);
    assert_eq!(hits[0].locked, 0);
}

#[test]
fn cross_boundary_stack_hit_does_not_exempt_open_memory() {
    let data = std::array::from_fn::<_, 64, _>(|i| i as u8);
    let mut stack = region(0, 32, 0);
    stack.name = "[stack]".into();
    let regions = [stack, region(32, 64, 0)];
    let pattern = inverted(&data[24..40]);
    let hits = scan_regions(&regions, &[&pattern], |at, buf| {
        buf.copy_from_slice(&data[at as usize..at as usize + buf.len()]);
        Ok(())
    })
    .unwrap();
    assert_eq!(hits[0].open, 1);
    assert_eq!(hits[0].stack, 0);
}

#[test]
fn open_hits_record_one_location_per_region_and_keep_the_count() {
    let regions = [region(0, 64, 0), region(4096, 4160, 0)];
    let pattern = inverted(&[0u8; 4]);
    let hits = scan_regions(&regions, &[&pattern], |_, buf| {
        buf.fill(0);
        Ok(())
    })
    .unwrap();
    assert_eq!(hits[0].open, 2 * 61, "every hit is counted");
    assert_eq!(
        hits[0].places.len(),
        2,
        "one location per region: {:?}",
        hits[0].places
    );
}

/// Only EIO counts as sealed; a readable region or another error invalidates.
#[test]
fn sealed_regions_must_fail_with_eio() {
    use super::linux_read::verify_sealed;
    let region = super::Region {
        name: super::linux_read::SECRETMEM.to_string(),
        start: 0x1000,
        end: 0x2000,
        locked_kb: 0,
    };
    let regions = [region];
    let eio = |_: u64, _: &mut [u8]| Err(std::io::Error::from_raw_os_error(libc::EIO));
    assert!(verify_sealed(&regions, eio).is_ok());
    assert!(
        verify_sealed(&regions, |_, _| Ok(())).is_err(),
        "readable secretmem accepted"
    );
    let other = |_: u64, _: &mut [u8]| Err(std::io::Error::from_raw_os_error(libc::EFAULT));
    assert!(
        verify_sealed(&regions, other).is_err(),
        "other error accepted"
    );
}

#[test]
fn stack_bounds_cover_live_locals_and_exclude_the_parent_stack() {
    let parent = 0u8;
    let address = std::ptr::from_ref(&parent).addr() as u64;
    let (start, end) = super::linux_stack::own_stack();
    assert!(start <= address && address < end);
    std::thread::spawn(move || {
        let own = 0u8;
        let own_address = std::ptr::from_ref(&own).addr() as u64;
        let (start, end) = super::linux_stack::own_stack();
        assert!(start <= own_address && own_address < end);
        assert!(address < start || address >= end);
    })
    .join()
    .unwrap();
    std::hint::black_box(&parent);
}

/// A kernel can merge the stack with a mapping right above it. That mapping may vanish during the search.
#[test]
fn stack_bounds_exclude_a_merged_neighbour() {
    let size = usize::try_from(super::linux_stack::THREAD_STACK).unwrap();
    let above: Vec<Vec<u8>> = (0..8).map(|_| vec![1u8; size]).collect();
    let threads: Vec<_> = (0..8)
        .map(|_| {
            std::thread::Builder::new()
                .stack_size(size)
                .spawn(|| {
                    let (start, end) = super::linux_stack::own_stack();
                    std::thread::sleep(std::time::Duration::from_millis(100));
                    end - start
                })
                .unwrap()
        })
        .collect();
    for thread in threads {
        let found = thread.join().unwrap();
        assert!(found <= super::linux_stack::THREAD_STACK, "{found} bytes");
    }
    std::hint::black_box(&above);
}
