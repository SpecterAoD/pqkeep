use pqkeep::security::{Passphrase, StrongPassphrase};

fn main() {
    let _ = |p: Passphrase| {
        let _: StrongPassphrase = p;
    };
}
