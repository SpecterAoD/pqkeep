use std::collections::HashSet;

use hkdf::Hkdf;
use sha2::Sha256;

pub mod pq;
// PQKeep patch (#478): scrypt and the P-256 tag recipients are opt-in features.
#[cfg(feature = "scrypt")]
pub mod scrypt;
#[cfg(not(feature = "scrypt"))]
pub(crate) mod scrypt {
    // The header check (scrypt must be the only recipient) stays active without the feature.
    pub(crate) const SCRYPT_RECIPIENT_TAG: &str = "scrypt";
}
#[cfg(all(feature = "legacy", feature = "p256-tag"))]
pub mod tag;
#[cfg(feature = "p256-tag")]
pub mod tagpq;
#[cfg(feature = "legacy-decrypt")]
pub mod x25519;


// Keep the HRPs available for CLI dispatch even when a recipient type is disabled.
#[cfg(any(feature = "legacy-decrypt", feature = "cli-common"))]
pub(crate) const X25519_RECIPIENT_PREFIX: bech32::Hrp = bech32::Hrp::parse_unchecked("age");
pub(crate) const PQ_RECIPIENT_PREFIX: bech32::Hrp = bech32::Hrp::parse_unchecked("age1pq");
#[cfg(any(feature = "legacy", feature = "cli-common"))]
pub(crate) const TAG_RECIPIENT_PREFIX: bech32::Hrp = bech32::Hrp::parse_unchecked("age1tag");
pub(crate) const TAGPQ_RECIPIENT_PREFIX: bech32::Hrp = bech32::Hrp::parse_unchecked("age1tagpq");

/// Derives a tag for the tagged age recipient formats.
fn stanza_tag(ikm: &[u8], salt: &str) -> [u8; 4] {
    let (tag, _) = Hkdf::<Sha256>::extract(Some(salt.as_bytes()), ikm);
    tag[..4].try_into().expect("correct length")
}

fn label_pq_only() -> HashSet<String> {
    ["postquantum".into()].into_iter().collect()
}
