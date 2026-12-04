//! DE: Negativ- und Grenztests der Linux-Rückstandsmessung.
//! EN: Negative and boundary tests for the Linux residue measurement.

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
