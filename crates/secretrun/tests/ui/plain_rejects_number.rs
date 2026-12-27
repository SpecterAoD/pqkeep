use secretrun::{Limits, run};

fn main() {
    let _ = run(Limits::kib(64, 64), (), |()| (true, 1u64));
}
