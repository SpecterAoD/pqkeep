# pqkeep-container

A private key in a JSON file, encrypted with AES-256-GCM under a key derived from a passphrase with Argon2id. The file is
written atomically, and its header is authenticated. Derivation and encryption run in locked memory with
[`secretrun`](https://crates.io/crates/secretrun).

This is the key file of [PQKeep](https://github.com/SpecterAoD/pqkeep). Linux on `x86_64` and aarch64 only; other targets
refuse to build. Early release. No external review yet; one is planned before 1.0.

## Use

```rust,no_run
use std::path::Path;

use ml_dsa::{KeyExport, Keypair, MlDsa65, SigningKey};
use pqkeep_container::crypto::kdf::KdfProfile;
use pqkeep_container::crypto::{KeyAlgorithm, SecretBytes, guarded};
use pqkeep_container::envelope::{self, KeyFile, Metadata, Overwrite};
use pqkeep_container::passphrase::{Passphrase, UncheckedPassphrase};
use secretrun::{Public, SecretAlloc};

#[global_allocator]
static ALLOCATOR: SecretAlloc = SecretAlloc::system();

// Seed of 32 bytes, public key of 1952 bytes. The name is part of every key file and must never change.
const KEY: KeyAlgorithm = KeyAlgorithm::new("EXAMPLE-ML-DSA-65", 32, 1952, public_key);

fn public_key(seed: &SecretBytes) -> pqkeep_container::Result<Vec<u8>> {
    let Public(key) = guarded::run(guarded::FORMAT, seed, |seed| {
        let mut out = [0u8; 1952];
        if let Ok(seed) = seed.expose().try_into() {
            out.copy_from_slice(&SigningKey::<MlDsa65>::from_seed(seed).verifying_key().to_bytes());
        }
        Public(out)
    })?;
    Ok(key.to_vec())
}

fn main() -> pqkeep_container::Result<()> {
    let passphrase = Passphrase::new("read this from the user")?;
    let metadata = Metadata { name: "Example".into(), ..Metadata::default() };
    let params = KdfProfile::Standard.params();
    let file = KeyFile::generate(&UncheckedPassphrase(&passphrase), KEY, &metadata, &params)?;
    envelope::save(&file, Path::new("example.key.json"), Overwrite::No)?;

    let (file, _warnings) = envelope::load(Path::new("example.key.json"), &[KEY])?;
    let key = file.unlock(&passphrase)?;
    assert_eq!(key.secret().len(), 32);
    Ok(())
}
```

- **Allocator.** The program installs `SecretAlloc`. Without it every call returns `Error::AllocatorMissing`.
- **Locked memory.** Argon2id needs 256 MiB (`Standard`) or 1 GiB (`Hardened`) of `memfd_secret`, counted against
  `RLIMIT_MEMLOCK`. Raise the limit first
  ([how](https://github.com/SpecterAoD/pqkeep/blob/main/docs/INSTALL.md#locked-memory-memlock)). Without enough locked
  memory the call returns an error.
- **Directories others can write to are refused** as a target (error `shared_directory`). Use a private one.

## What it does not do

- **It does not check how strong a passphrase is.** `UncheckedPassphrase` says so. Implement `NewPassphrase` for a type of
  your own that has passed your check.
- **It does not encrypt the metadata.** Name, organisation and the public key are readable in the file.
- **It does not remove copies made before the call**, for example a passphrase that was in a `String`.
- The limits of [`secretrun`](https://crates.io/crates/secretrun) apply here too.

The feature `test-support` is for the tests of this repository and refuses release builds.

[File format](https://github.com/SpecterAoD/pqkeep/blob/main/docs/KEY_CONTAINER.md) ·
[threat model](https://github.com/SpecterAoD/pqkeep/blob/main/docs/THREAT_MODEL.md) ·
[report a vulnerability](https://github.com/SpecterAoD/pqkeep/security/policy)
