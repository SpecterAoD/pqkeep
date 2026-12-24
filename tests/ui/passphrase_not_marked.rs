use pqkeep::crypto::kdf::KdfParams;
use pqkeep::envelope::{KeyFile, Metadata};
use pqkeep::passphrase::Passphrase;

fn main() {
    let _ = |p: Passphrase, m: Metadata, k: KdfParams| {
        let _ = KeyFile::generate(&p, pqkeep::AGE_HYBRID, &m, &k);
    };
}
