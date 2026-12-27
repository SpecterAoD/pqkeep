use secretrun::{Limits, run};

fn main() {
    let _ = run(Limits::kib(64, 64), (), |()| Some([0u8; 32]));
}
