//! What is measured, per algorithm.

use crate::{aes_gcm, argon, ml_kem};
use pqkeep_platform::hardened::Kind;

/// Gets the externally computed values; true if the provider did what the case expects.
pub type Call = fn(&[u8]) -> bool;

pub type Timed = Box<dyn FnMut(&[u8]) -> bool>;

pub struct Bench {
    pub label: &'static str,
    pub rounds: u32,
    pub kind: Kind,
    pub call: Timed,
}

pub struct Algorithm {
    pub kind: Kind,
    pub null: Call,
    pub cases: Vec<(&'static str, Call)>,
}

const fn kdf(memory_kib: u32) -> Kind {
    Kind::Kdf {
        memory_kib: memory_kib as usize,
    }
}

pub fn find(name: &str) -> Algorithm {
    let argon = |call: Call| Algorithm {
        kind: kdf(argon::MEMORY_KIB),
        null: argon::null,
        cases: vec![("success", call)],
    };
    match name {
        "aes-gcm" => Algorithm {
            kind: Kind::Aead,
            null: |_| aes_gcm::null(4096),
            cases: vec![
                ("success", |_| aes_gcm::success(4096)),
                ("wrong-tag", aes_gcm::wrong_tag),
            ],
        },
        "ml-kem-768" => Algorithm {
            kind: Kind::Kem,
            null: ml_kem::null,
            cases: vec![("success", ml_kem::success), ("rejected", ml_kem::rejected)],
        },
        "argon2id-p1" => argon(argon::success::<1>),
        "argon2id-p4" if cfg!(not(feature = "parallel")) => argon(argon::success::<4>),
        "argon2id-p4-threads" if cfg!(feature = "parallel") => argon(argon::success::<4>),
        _ => panic!("unknown algorithm, or built with the wrong features"),
    }
}

/// Realistic sizes for timing.
pub fn benches(name: &str) -> Vec<Bench> {
    let aead = |label, len, rounds| {
        let mut buf = vec![0u8; len];
        Bench {
            label,
            rounds,
            kind: Kind::Aead,
            call: Box::new(move |_| aes_gcm::seal_in(&mut buf)),
        }
    };
    let argon = |lanes| Bench {
        label: "64 MiB, t=3",
        rounds: 3,
        kind: kdf(65536),
        call: Box::new(move |_| argon::derive(65536, lanes, &mut [0u8; 32])),
    };
    match name {
        "aes-gcm" => vec![aead("4096", 4096, 2000), aead("1048576", 1 << 20, 100)],
        "ml-kem-768" => vec![Bench {
            label: "keygen+encaps+decaps",
            rounds: 1000,
            kind: Kind::Kem,
            call: Box::new(ml_kem::success),
        }],
        "argon2id-p1" => vec![argon(1)],
        _ => vec![argon(4)],
    }
}
