use serde_json::de::{Deserializer, ScratchProtection};
use std::sync::{Arc, Mutex};

#[derive(Default)]
struct Evidence {
    wipes: usize,
    drops: usize,
    original_capacity: usize,
    all_zero: bool,
}

struct Protection(Arc<Mutex<Evidence>>);

impl ScratchProtection for Protection {
    fn wipe(&mut self, scratch: &mut Vec<u8>) {
        let mut evidence = self.0.lock().unwrap();
        evidence.wipes += 1;
        evidence.original_capacity = scratch.capacity();
        // SAFETY: Every byte in the Vec allocation belongs to the protected scratch owner.
        unsafe { std::ptr::write_bytes(scratch.as_mut_ptr(), 0, scratch.capacity()) };
        evidence.all_zero = (0..scratch.capacity())
            .all(|i| unsafe { scratch.as_ptr().add(i).read_volatile() == 0 });
    }
}

impl Drop for Protection {
    fn drop(&mut self) {
        let mut evidence = self.0.lock().unwrap();
        assert_eq!(
            evidence.wipes, 1,
            "protection dropped before exactly one wipe"
        );
        assert!(evidence.all_zero, "scratch was not entirely cleared");
        evidence.drops += 1;
    }
}

#[test]
fn rejected_populated_scratch_is_wiped_before_unlock() {
    let evidence = Arc::new(Mutex::new(Evidence::default()));
    let marker = std::hint::black_box(0x9bu8);
    let scratch = vec![marker; 256];
    let capacity = scratch.capacity();
    let protection = Box::new(Protection(evidence.clone()));
    assert!(Deserializer::from_slice_with_protection(b"null", scratch, protection).is_err());
    let result = evidence.lock().unwrap();
    assert_eq!(result.wipes, 1);
    assert_eq!(result.drops, 1);
    assert_eq!(result.original_capacity, capacity);
}

#[test]
fn rejected_undersized_scratch_is_wiped_before_unlock() {
    let evidence = Arc::new(Mutex::new(Evidence::default()));
    let scratch = Vec::with_capacity(64);
    let protection = Box::new(Protection(evidence.clone()));
    assert!(Deserializer::from_slice_with_protection(b"null", scratch, protection).is_err());
    let result = evidence.lock().unwrap();
    assert_eq!(
        (result.wipes, result.drops, result.original_capacity),
        (1, 1, 64)
    );
}

#[test]
fn accepted_scratch_is_wiped_after_parsing() {
    let evidence = Arc::new(Mutex::new(Evidence::default()));
    let scratch = Vec::with_capacity(256);
    let protection = Box::new(Protection(evidence.clone()));
    let result = serde_json::de::from_slice_with_protection::<serde_json::Value>(
        b"null", scratch, protection,
    );
    if cfg!(any(
        feature = "float_roundtrip",
        feature = "arbitrary_precision"
    )) {
        assert!(result.is_err());
    } else {
        assert!(result.unwrap().is_null());
    }
    let result = evidence.lock().unwrap();
    assert_eq!(
        (result.wipes, result.drops, result.original_capacity),
        (1, 1, 256)
    );
}
