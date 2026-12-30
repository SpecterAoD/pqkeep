//! Operations somebody else can trigger with input of his choice, for the statistical measurement. The two classes
//! differ only in what must not show: which part of a refused input is wrong, or which key or point is used.

use std::hint::black_box;
use std::time::Instant;

use bytes::BytesMut;
use ml_kem::kem::{Decapsulate, FromSeed};
use ml_kem::{MlKem768, MlKem1024};
use pgp::crypto::aead::AeadAlgorithm;
use pgp::crypto::aes_kw;
use pgp::crypto::sym::SymmetricKeyAlgorithm::AES256;
use pqkeep_container::crypto::{KeyAlgorithm, SecretBytes, aead};
use pqkeep_openpgp::{PGP_HYBRID, PGP_HYBRID_LEVEL5};

use crate::checks::random;
use crate::controls::{all_differences, first_difference};
use crate::paths::{CREATED, sealed_file};
use crate::welch::Sampler;

/// Name, samples per run, preparation.
type Timed = (&'static str, usize, fn() -> Box<Sampler>);

pub const CASES: &[Timed] = &[
    ("control-time-leaks", 40_000, || compare(first_difference)),
    ("control-time-clean", 40_000, || compare(all_differences)),
    ("control-hidden-leaks", 40_000, || {
        tag(AeadAlgorithm::Gcm, true)
    }),
    ("time-aes-gcm-tag", 40_000, || {
        tag(AeadAlgorithm::Gcm, false)
    }),
    ("time-aes-ocb-tag", 40_000, || {
        tag(AeadAlgorithm::Ocb, false)
    }),
    ("time-aes-kw-refused", 40_000, key_unwrap),
    ("time-container-tag", 5_000, container),
    ("time-x25519-key", 10_000, || x25519(true)),
    ("time-x25519-point", 10_000, || x25519(false)),
    ("time-x448-key", 4_000, || x448(true)),
    ("time-x448-point", 4_000, || x448(false)),
    ("time-ml-kem-768-implicit-rejection", 10_000, decaps_768),
    ("time-ml-kem-1024-implicit-rejection", 10_000, decaps_1024),
    ("time-pgp-refused-part", 300, || message(PGP_HYBRID)),
    ("time-pgp-refused-part-level5", 300, || {
        message(PGP_HYBRID_LEVEL5)
    }),
];

/// `prepare` does the same work for both classes; only `operation` is measured.
fn sampler<T, R>(
    mut prepare: impl FnMut(bool) -> T + 'static,
    operation: impl Fn(&mut T) -> R + 'static,
) -> Box<Sampler> {
    Box::new(move |class| {
        let mut input = prepare(class);
        let start = Instant::now();
        let result = black_box(operation(black_box(&mut input)));
        let taken = start.elapsed();
        drop(result);
        i64::try_from(taken.as_nanos()).expect("short operation")
    })
}

/// `a` or `b`, with the same accesses for both.
fn pick<const N: usize>(class: bool, a: &[u8; N], b: &[u8; N]) -> [u8; N] {
    let mask = black_box(u8::from(class).wrapping_neg());
    std::array::from_fn(|i| (a[i] & mask) | (b[i] & !mask))
}

/// Wrong in the last byte only, or random.
fn near_or_far<const N: usize>(class: bool, right: &[u8; N]) -> [u8; N] {
    let mut near = *right;
    near[N - 1] ^= 1;
    pick(class, &near, &random())
}

fn compare(equal: fn(&[u8], &[u8]) -> bool) -> Box<Sampler> {
    let right = random::<32>();
    sampler(
        move |class| near_or_far(class, &right),
        // Repeated, as one comparison is shorter than the resolution of the clock.
        move |guess| {
            (0..16)
                .filter(|_| equal(black_box(&guess[..]), &right))
                .count()
        },
    )
}

/// Refuses a damaged tag. `leak`: a comparison that stops early is added, the difference to be found.
fn tag(aead: AeadAlgorithm, leak: bool) -> Box<Sampler> {
    let key = random::<32>();
    let nonce = vec![1; aead.nonce_size().expect("nonce")];
    let mut sealed = BytesMut::from(&random::<200>()[..]);
    aead.encrypt_in_place(&AES256, &key, &nonce, b"header", &mut sealed)
        .expect("encryption");
    let body = sealed.len() - 16;
    let right = <[u8; 16]>::try_from(&sealed[body..]).expect("tag");
    let prepare = move |class| {
        let mut data = sealed.clone();
        data[body..].copy_from_slice(&near_or_far(class, &right));
        data
    };
    sampler(prepare, move |data| {
        let early = leak && first_difference(&data[body..], &right);
        let opened = aead.decrypt_in_place(&AES256, &key, &nonce, b"header", data);
        assert!(opened.is_err() && !early);
    })
}

fn key_unwrap() -> Box<Sampler> {
    let key = random::<32>();
    let wrapped = aes_kw::wrap(&key, &random::<32>()).expect("key wrap");
    let wrapped = <[u8; 40]>::try_from(&wrapped[..]).expect("length");
    let prepare = move |class| near_or_far(class, &wrapped);
    sampler(prepare, move |data| {
        assert!(aes_kw::unwrap(&key, data).is_err())
    })
}

fn container() -> Box<Sampler> {
    let key = SecretBytes::from_slice(&random::<32>()).expect("secret memory");
    let sealed = aead::seal(&key, &random::<160>(), b"header").expect("encryption");
    let right = <[u8; 16]>::try_from(&sealed.ciphertext[160..]).expect("tag");
    let prepare = move |class| {
        let mut data = sealed.ciphertext.clone();
        data[160..].copy_from_slice(&near_or_far(class, &right));
        data
    };
    sampler(prepare, move |data| {
        assert!(aead::open(&key, &sealed.nonce, data, b"header").is_err());
    })
}

/// A fixed or a random key (or point), the other one stays the same.
fn x25519(vary_key: bool) -> Box<Sampler> {
    let (fixed, other) = (random::<32>(), random::<32>());
    sampler(
        move |class| pick(class, &fixed, &random()),
        move |input| {
            let (key, point) = if vary_key {
                (*input, other)
            } else {
                (other, *input)
            };
            let key = x25519_dalek::StaticSecret::from(key);
            key.diffie_hellman(&x25519_dalek::PublicKey::from(point))
                .to_bytes()
        },
    )
}

fn x448(vary_key: bool) -> Box<Sampler> {
    let public = |key: [u8; 56]| *x448::PublicKey::from(&x448::StaticSecret::from(key)).as_bytes();
    let (fixed, other) = (random::<56>(), random::<56>());
    let (fixed_point, other_point) = (public(fixed), public(other));
    sampler(
        move |class| {
            let varied = random::<56>();
            // Points on the curve: others are refused early.
            let point = public(varied);
            match vary_key {
                true => (pick(class, &fixed, &varied), other_point),
                false => (other, pick(class, &fixed_point, &point)),
            }
        },
        |(key, point)| {
            let point = x448::PublicKey::from_bytes(&*point).expect("point");
            *x448::StaticSecret::from(*key)
                .diffie_hellman(&point)
                .as_bytes()
        },
    )
}

// The parameter sets have no common trait for this in the public API.
macro_rules! decaps_case {
    ($name:ident, $kem:ident) => {
        /// A valid ciphertext or one with a changed byte: both fresh, the result must not show which.
        fn $name() -> Box<Sampler> {
            let (own, public) = $kem::from_seed(&random::<64>().into());
            sampler(
                move |class| {
                    let (mut data, _) = public.encapsulate_deterministic(&random::<32>().into());
                    data[0] ^= u8::from(class);
                    data
                },
                move |data| own.decapsulate(data),
            )
        }
    };
}
decaps_case!(decaps_768, MlKem768);
decaps_case!(decaps_1024, MlKem1024);

/// A whole message, refused because of its ML-KEM ciphertext or because of its wrapped session key.
fn message(algorithm: KeyAlgorithm) -> Box<Sampler> {
    let (fixture, source) = sealed_file(algorithm);
    let sealed = std::fs::read(&source).expect("file");
    // One recipient packet with a length of two octets: header, body.
    assert!(
        sealed[0] == 0xC1 && (192..224).contains(&sealed[1]),
        "packet format"
    );
    let end = 3 + ((usize::from(sealed[1]) - 192) << 8) + usize::from(sealed[2]) + 192;
    let prepare = move |class: bool| {
        let mut damaged = sealed.clone();
        // The wrapped key is at the end of the packet, the ML-KEM ciphertext in front of it.
        damaged[if class { end - 1 } else { end - 200 }] ^= 1;
        std::fs::write(&source, damaged).expect("file");
        (source.clone(), source.with_extension("out"))
    };
    sampler(prepare, move |(source, target)| {
        // The whole fixture moves in here, else its directory is deleted.
        let fixture = &fixture;
        assert!(pqkeep_openpgp::pgp_decrypt_file(source, target, &fixture.key, CREATED).is_err());
    })
}
