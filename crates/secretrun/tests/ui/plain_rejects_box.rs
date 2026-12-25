fn main() {
    let _ = secretrun::run(secretrun::Limits::kib(64, 64), || Box::new(1u8));
}
