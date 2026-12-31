# pqkeep-openpgp

OpenPGP files and signatures with hybrid post-quantum keys (RFC 9980): ML-KEM-768+X25519 for encryption and
ML-DSA-65+Ed25519 for signatures (`PGP_HYBRID`), or ML-KEM-1024+X448 and ML-DSA-87+Ed448 as an explicit choice
(`PGP_HYBRID_LEVEL5`). The keys lie in a passphrase-protected
[`pqkeep-container`](https://crates.io/crates/pqkeep-container) file. The OpenPGP implementation is the unmodified
[`pgp`](https://crates.io/crates/pgp) crate (rPGP); operations with the private key run in locked memory with
[`secretrun`](https://crates.io/crates/secretrun).

This is the OpenPGP part of [PQKeep](https://github.com/SpecterAoD/pqkeep). Linux on `x86_64` and aarch64 only; other
targets refuse to build. Early release. No external review yet; one is planned before 1.0.

## Use

```rust,no_run
use std::path::Path;

use pqkeep_container::crypto::kdf::KdfProfile;
use pqkeep_container::envelope::{self, KeyFile, Metadata, Overwrite};
use pqkeep_container::passphrase::{Passphrase, UncheckedPassphrase};
use pqkeep_openpgp::{
    PGP_HYBRID, created_secs, pgp_decrypt_file, pgp_encrypt_file, pgp_export, pgp_sign_file, pgp_verify_file,
};
use secretrun::SecretAlloc;

#[global_allocator]
static ALLOCATOR: SecretAlloc = SecretAlloc::system();

fn main() -> pqkeep_container::Result<()> {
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

- **Allocator and locked memory:** as described for
  [`pqkeep-container`](https://crates.io/crates/pqkeep-container). An operation needs about 4.5 MiB, decrypting
  5.5 MiB, unlocking a key 256 MiB or 1 GiB.
- **Existing target files** are not overwritten, and a failed operation leaves no output. Directories others can write to
  are refused for key files.

## What it does not do

- **Classic OpenPGP keys and messages** (RSA, ECC) are refused, before `pgp` parses them.
- **`pgp_decrypt_file` does not verify signatures**, it only reports that the message contains one. Without a verified
  signature nothing is known about the sender: anyone with the certificate can encrypt. `pgp_decrypt_verify_file` takes
  the sender's certificate and leaves an output only if the message contains a valid signature of it.
- **`pgp_encrypt_file` does not sign**; `pgp_encrypt_sign_file` does, inside the message, and names the recipients.
- **A signature need not say for whom it was made.** If one inside a message names recipients, `pgp_decrypt_verify_file`
  only accepts it if the own certificate is one of them; `pgp_verify_file` refuses a detached signature that names any.
- **Only signatures of the given certificate count.** `pgp_verify_file` needs one valid signature of it in the file and
  ignores others, classic ones included. It does not report who else signed.
- **It does not ask a key server.** It only knows revocations that are in the certificate file.
- **`pgp_revoke` only writes the revocation certificate.** It takes effect once others have it; distributing it is up to you.
  `pgp_add_revocation` adds it to a certificate and writes the result as a new file.
- **A signature time is set by the signer.** Whoever has a stolen key can backdate signatures; `pgp_verify_file_strict`
  also requires that the key is valid now.
- The limits of [`secretrun`](https://crates.io/crates/secretrun) apply here too.

[Details and limits](https://github.com/SpecterAoD/pqkeep/blob/main/docs/PGP.md) ·
[threat model](https://github.com/SpecterAoD/pqkeep/blob/main/docs/THREAT_MODEL.md) ·
[report a vulnerability](https://github.com/SpecterAoD/pqkeep/security/policy)
