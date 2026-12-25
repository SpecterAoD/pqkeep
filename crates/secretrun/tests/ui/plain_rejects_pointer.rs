fn main() {
    let _ = secretrun::run(secretrun::Limits::kib(64, 64), || core::ptr::null::<u8>());
}
