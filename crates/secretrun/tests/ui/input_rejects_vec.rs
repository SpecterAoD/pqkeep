use secretrun::{Limits, Public, run};

fn main() {
    let key = vec![7u8; 32];
    let _ = run(Limits::kib(64, 64), (&key, Public(1u8)), |(key, _)| key[0] == 7);
}
