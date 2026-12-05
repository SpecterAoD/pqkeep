fn main() {
    let _ = pqkeep_platform::secret_heap::scope(64, || &[1u8, 2][..]);
}
