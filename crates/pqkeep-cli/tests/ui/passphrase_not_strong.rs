use pqkeep_cli::passphrase::Passphrase;
use pqkeep_cli::security::StrongPassphrase;

fn main() {
    let _ = |p: Passphrase| {
        let _: StrongPassphrase = p;
    };
}
