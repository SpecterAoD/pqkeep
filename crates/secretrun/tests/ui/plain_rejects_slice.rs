fn main() {
    let _ = secretrun::run(secretrun::Limits::kib(64, 64), || &[1u8, 2][..]);
}
