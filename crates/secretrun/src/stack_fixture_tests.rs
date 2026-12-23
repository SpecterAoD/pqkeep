#![allow(clippy::unwrap_used)]
use super::*;

#[test]
fn bounds_cover_live_locals_and_remain_stable_across_allocation() {
    let marker = 0u8;
    let (start, bytes) = current_stack_range().unwrap();
    let address = std::ptr::from_ref(&marker).addr();
    assert!(start <= address && address < start + bytes);
    let allocation = vec![0u8; 2 * 1024 * 1024];
    std::hint::black_box(&allocation);
    assert_eq!(current_stack_range().unwrap(), (start, bytes));
    drop(allocation);
    assert_eq!(current_stack_range().unwrap(), (start, bytes));
}

#[test]
fn spawned_thread_bounds_exclude_the_live_parent_stack() {
    let parent = 0u8;
    let address = std::ptr::from_ref(&parent).addr();
    std::thread::spawn(move || {
        let own = 0u8;
        let (start, bytes) = current_stack_range().unwrap();
        let own_address = std::ptr::from_ref(&own).addr();
        assert!(start <= own_address && own_address < start + bytes);
        assert!(address < start || address >= start + bytes);
    })
    .join()
    .unwrap();
    std::hint::black_box(&parent);
}
