use secretrun::{Limits, Public, run};

fn main() {
    let _ = run(Limits::kib(64, 64), (), |()| Public(&[1u8, 2][..]));
}
