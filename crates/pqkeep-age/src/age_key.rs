//! Hybrid age identity `mlkem768x25519` in the PQKeep key container (#478). Only the 32-byte
//! X-Wing seed is stored (encrypted like every key); derivations run on a locked stack and
//! heap. There are no plaintext identity files.

use secretrun::{Public, Returned};

use pqkeep_container::crypto::{KeyAlgorithm, SecretBytes, guarded, rng};
use pqkeep_container::{Error, Result};

/// X-Wing seed length.
pub const SEED_LEN: usize = 32;
/// X-Wing public key length.
pub const PUBLIC_LEN: usize = 1216;

/// Hybrid age identity `mlkem768x25519` (X-Wing seed), only for `pqkeep age` (#478).
pub const AGE_HYBRID: KeyAlgorithm =
    KeyAlgorithm::new("AGE-MLKEM768X25519", SEED_LEN, PUBLIC_LEN, public_from_seed);

fn seed_array(seed: &[u8]) -> Result<&[u8; SEED_LEN]> {
    seed.try_into()
        .map_err(|_| Error::InvalidInput { field: "age_seed" })
}

/// Runs `f` on a locked stack and heap.
pub(crate) fn locked<R: Returned>(f: impl FnOnce() -> R) -> Result<R> {
    guarded::run(guarded::FORMAT, f)
}

/// X-Wing public key for the seed.
///
/// # Errors
/// Wrong seed length, memory lock.
pub fn public_from_seed(seed: &[u8]) -> Result<Vec<u8>> {
    let seed = seed_array(seed)?;
    let (ok, Public(public)) = locked(|| {
        let mut out = [0u8; PUBLIC_LEN];
        let derived = age::pq::Identity::from_seed(seed)
            .ok()
            .map(|identity| identity.to_public().to_bytes())
            .filter(|bytes| bytes.len() == PUBLIC_LEN);
        let ok = derived.is_some();
        if let Some(bytes) = derived {
            out.copy_from_slice(&bytes);
        }
        (ok, Public(out))
    })?;
    if ok {
        Ok(public.to_vec())
    } else {
        Err(Error::InvalidInput { field: "age_seed" })
    }
}

/// Fresh random seed (locked) and its public key.
///
/// # Errors
/// RNG, memory lock.
pub fn generate() -> Result<(SecretBytes, Vec<u8>)> {
    let seed = rng::secret(SEED_LEN)?;
    let public = public_from_seed(seed.expose())?;
    Ok((seed, public))
}

/// age recipient for the public key.
///
/// # Errors
/// Invalid public key.
pub fn recipient(public: &[u8]) -> Result<String> {
    age::pq::Recipient::from_bytes(public)
        .map(|r| r.to_string())
        .map_err(|_| Error::InvalidInput {
            field: "age_recipient",
        })
}

/// Identity from the seed; call only inside [`locked`].
pub(crate) fn identity(seed: &[u8]) -> Option<age::pq::Identity> {
    age::pq::Identity::from_seed(seed_array(seed).ok()?).ok()
}
