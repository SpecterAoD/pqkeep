fn main() {
    let _ = secretrun::run(secretrun::Limits::kib(64, 64), || Some([0u8; 32]));
}
