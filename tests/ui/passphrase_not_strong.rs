use pqkeep::passphrase::Passphrase;
use pqkeep::security::StrongPassphrase;

fn main() {
    let _ = |p: Passphrase| {
        let _: StrongPassphrase = p;
    };
}
