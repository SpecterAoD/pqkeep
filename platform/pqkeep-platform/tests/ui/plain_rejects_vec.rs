fn main() {
    let _ = pqkeep_platform::secret_heap::scope(64, || vec![1u8]);
}
