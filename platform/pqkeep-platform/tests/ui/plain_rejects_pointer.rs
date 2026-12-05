fn main() {
    let _ = pqkeep_platform::secret_heap::scope(64, || core::ptr::null::<u8>());
}
