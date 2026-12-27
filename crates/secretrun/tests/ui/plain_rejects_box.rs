use secretrun::{Limits, Public, run};

fn main() {
    let _ = run(Limits::kib(64, 64), (), |()| Public(Box::new(1u8)));
}
