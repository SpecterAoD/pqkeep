use pqkeep_cli::crypto::kdf::KdfParams;
use pqkeep_cli::envelope::{KeyFile, Metadata};
use pqkeep_cli::passphrase::Passphrase;

fn main() {
    let _ = |p: Passphrase, m: Metadata, k: KdfParams| {
        let _ = KeyFile::generate(&p, pqkeep_cli::AGE_HYBRID, &m, &k);
    };
}
