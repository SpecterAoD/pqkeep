# pqkeep

The libraries of [PQKeep](https://github.com/SpecterAoD/pqkeep) under one name: hybrid post-quantum keys in a
passphrase-protected key file, and OpenPGP files and signatures with them (RFC 9980). Operations with secrets run in
locked memory.

**This crate is a library.** `cargo install pqkeep` installs nothing: the command line program and age files need a
patched `age` and are not on crates.io. Signed builds of the program are on the
[releases page](https://github.com/SpecterAoD/pqkeep/releases).

| Module | Crate | Content |
|---|---|---|
| `crypto`, `envelope`, `error`, `io`, `passphrase` | [`pqkeep-container`](https://crates.io/crates/pqkeep-container) | key files |
| `openpgp` | [`pqkeep-openpgp`](https://crates.io/crates/pqkeep-openpgp) | OpenPGP files and signatures |
| `secretrun` | [`secretrun`](https://crates.io/crates/secretrun) | locked memory, allocator |

Linux on `x86_64` and aarch64 only; other targets refuse to build. Early release. No external review yet; one is planned
before 1.0.

## Use

```rust,no_run
use std::path::Path;

use pqkeep::crypto::kdf::KdfProfile;
use pqkeep::envelope::{self, KeyFile, Metadata, Overwrite};
use pqkeep::openpgp::{
    PGP_HYBRID, created_secs, pgp_decrypt_file, pgp_encrypt_file, pgp_export, pgp_sign_file, pgp_verify_file,
};
use pqkeep::passphrase::{Passphrase, UncheckedPassphrase};
use pqkeep::secretrun::SecretAlloc;

#[global_allocator]
static ALLOCATOR: SecretAlloc = SecretAlloc::system();

fn main() -> pqkeep::Result<()> {
    let user_id = "Jane Doe <jane@example.org>";
    let passphrase = Passphrase::new("read this from the user")?;
    let metadata = Metadata { name: user_id.into(), ..Metadata::default() };
    let params = KdfProfile::Standard.params();
    let file = KeyFile::generate(&UncheckedPassphrase(&passphrase), PGP_HYBRID, &metadata, &params)?;
    envelope::save(&file, Path::new("jane.key.json"), Overwrite::No)?;

    // The creation time belongs to the key: the same one every time.
    let created = created_secs(file.created_utc())?;
    let key = file.unlock(&passphrase)?;
    let (certificate, report) = (Path::new("jane.asc"), Path::new("report.pdf"));
    pgp_export(&key, created, user_id, 730, certificate)?;

    pgp_encrypt_file(report, Path::new("report.pdf.pgp"), &[certificate])?;
    let message = pgp_decrypt_file(Path::new("report.pdf.pgp"), Path::new("copy.pdf"), &key, created)?;
    if message.unverified_signature {
        println!("contains a signature that was not verified");
    }

    pgp_sign_file(report, Path::new("report.pdf.asc"), &key, created)?;
    let fingerprint = pgp_verify_file(report, Path::new("report.pdf.asc"), certificate)?;
    println!("signed by {fingerprint}");
    Ok(())
}
```

Requirements, limits and what is not protected are described in the three crates.

[Threat model](https://github.com/SpecterAoD/pqkeep/blob/main/docs/THREAT_MODEL.md) ·
[report a vulnerability](https://github.com/SpecterAoD/pqkeep/security/policy)
