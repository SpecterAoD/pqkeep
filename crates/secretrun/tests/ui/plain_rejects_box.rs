fn main() {
    let _ = secretrun::secret_heap::scope(64, || Box::new(1u8));
}
