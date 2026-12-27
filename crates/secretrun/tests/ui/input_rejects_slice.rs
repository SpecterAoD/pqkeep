use secretrun::{Limits, run};

fn main() {
    let key = [7u8; 32];
    let _ = run(Limits::kib(64, 64), &key[..], |key| key[0] == 7);
}
