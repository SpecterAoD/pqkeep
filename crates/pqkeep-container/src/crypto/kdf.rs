//! Key derivation with Argon2id (RFC 9106). The parameters m, t, p and the
//! salt are stored in the container later so that decryption works on other
//! hardware. Bounds protect against weak parameters and against DoS via
//! tampered headers.

use argon2::{Algorithm, Argon2, AssociatedData, ParamsBuilder, Version};
use secretrun::{Limits, Public};

use crate::crypto::{SecretBytes, guarded};
use crate::{Error, Result};

#[cfg(test)]
#[path = "kdf_tests.rs"]
mod kdf_tests;

#[cfg(test)]
#[path = "argon_vector_tests.rs"]
mod vector_tests;

/// Derived key length (AES-256).
pub const OUTPUT_LEN: usize = 32;
/// Length of a newly generated salt.
pub const SALT_LEN: usize = 32;
/// Smallest accepted salt length.
pub const MIN_SALT_LEN: usize = 16;
/// Largest accepted salt length.
pub const MAX_SALT_LEN: usize = 64;

/// Memory lower bound: 64 MiB.
pub const MIN_MEMORY_KIB: u32 = 64 * 1024;
/// Memory upper bound: 1 GiB.
pub const MAX_MEMORY_KIB: u32 = 1024 * 1024;
/// Iterations lower bound.
pub const MIN_ITERATIONS: u32 = 3;
/// Iterations upper bound.
pub const MAX_ITERATIONS: u32 = 10;
/// Parallelism upper bound when reading.
pub const MAX_PARALLELISM: u32 = 16;
/// Parallelism of new keys. Argon2id runs on the calling thread only, because the protection of secret
/// memory ends at other threads; more lanes would therefore only help an attacker.
pub const PARALLELISM: u32 = 1;

/// Argon2id parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    /// Memory in KiB (m).
    pub memory_kib: u32,
    /// Iterations (t).
    pub iterations: u32,
    /// Parallelism (p).
    pub parallelism: u32,
}

/// Predefined profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum KdfProfile {
    /// 256 MiB, t = 3.
    #[default]
    Standard,
    /// 1 GiB, t = 4.
    Hardened,
}

impl KdfProfile {
    /// Parameters of the profile.
    #[must_use]
    pub fn params(self) -> KdfParams {
        let (memory_kib, iterations) = match self {
            Self::Standard => (256 * 1024, 3),
            Self::Hardened => (1024 * 1024, 4),
        };
        KdfParams {
            memory_kib,
            iterations,
            parallelism: PARALLELISM,
        }
    }
}

impl KdfParams {
    /// Checks all bounds. Too weak parameters are rejected on read as well
    /// (downgrade protection); too high ones prevent DoS.
    ///
    /// # Errors
    /// [`Error::KdfParams`].
    pub fn validate(&self) -> Result<()> {
        let ok = (MIN_MEMORY_KIB..=MAX_MEMORY_KIB).contains(&self.memory_kib)
            && (MIN_ITERATIONS..=MAX_ITERATIONS).contains(&self.iterations)
            && (1..=MAX_PARALLELISM).contains(&self.parallelism);
        if ok { Ok(()) } else { Err(Error::KdfParams) }
    }
}

/// Derives a 32-byte key from passphrase and salt.
///
/// # Errors
/// [`Error::KdfParams`], [`Error::InvalidInput`] (Salt/Passphrase), [`Error::Crypto`].
pub fn derive(passphrase: &SecretBytes, salt: &[u8], params: &KdfParams) -> Result<SecretBytes> {
    params.validate()?;
    if !(MIN_SALT_LEN..=MAX_SALT_LEN).contains(&salt.len()) {
        return Err(Error::InvalidInput { field: "salt" });
    }
    if passphrase.is_empty() {
        return Err(Error::InvalidInput {
            field: "passphrase",
        });
    }
    let mut key = guarded::zeroed(OUTPUT_LEN)?;
    argon2id(passphrase, salt, params, &[], &[], &mut key)?;
    Ok(key)
}

/// Argon2id core **without** bounds checks; call only via [`derive`].
/// `secret` (K) and `ad` (X) per RFC 9106, empty = unused. K is only used by the published test vector, so it is public here.
/// Separate so that the official RFC 9106 test vector (32 KiB) can be checked internally.
pub(crate) fn argon2id(
    passphrase: &SecretBytes,
    salt: &[u8],
    params: &KdfParams,
    secret: &[u8],
    ad: &[u8],
    out: &mut SecretBytes,
) -> Result<()> {
    let memory = usize::try_from(params.memory_kib).map_err(|_| Error::KdfParams)?;
    // Measured: 10 KiB of stack, on the heap exactly the memory of the parameters.
    let limits = Limits::kib(64, memory + 64);
    let input = (passphrase, out, Public((salt, *params, secret, ad)));
    let derived = guarded::run(
        limits,
        input,
        |(passphrase, out, Public((salt, params, secret, ad)))| {
            // `None`: the crate refuses the parameters.
            let argon_params = ParamsBuilder::new()
                .m_cost(params.memory_kib)
                .t_cost(params.iterations)
                .p_cost(params.parallelism)
                .output_len(out.len())
                .data(AssociatedData::new(ad).ok()?)
                .build()
                .ok()?;
            let argon =
                Argon2::new_with_secret(secret, Algorithm::Argon2id, Version::V0x13, argon_params);
            Some(argon.is_ok_and(|argon| {
                argon
                    .hash_password_into(passphrase.expose(), salt, out.expose_mut())
                    .is_ok()
            }))
        },
    )?;
    match derived {
        Some(true) => Ok(()),
        Some(false) => Err(Error::Crypto),
        None => Err(Error::KdfParams),
    }
}
