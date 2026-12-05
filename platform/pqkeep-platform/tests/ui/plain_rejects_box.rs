fn main() {
    let _ = pqkeep_platform::secret_heap::scope(64, || Box::new(1u8));
}
