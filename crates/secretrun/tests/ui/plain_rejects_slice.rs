fn main() {
    let _ = secretrun::secret_heap::scope(64, || &[1u8, 2][..]);
}
