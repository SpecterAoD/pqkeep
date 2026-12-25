fn main() {
    let _ = secretrun::run(secretrun::Limits::kib(64, 64), || vec![1u8]);
}
