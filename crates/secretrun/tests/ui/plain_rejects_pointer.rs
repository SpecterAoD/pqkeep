fn main() {
    let _ = secretrun::secret_heap::scope(64, || core::ptr::null::<u8>());
}
