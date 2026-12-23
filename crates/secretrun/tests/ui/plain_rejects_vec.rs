fn main() {
    let _ = secretrun::secret_heap::scope(64, || vec![1u8]);
}
