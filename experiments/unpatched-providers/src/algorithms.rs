//! What is measured, per algorithm.

use crate::io::PLAIN_LEN;
use crate::{aes_gcm, age_file, argon, ml_kem, pgp_file, single};
use secretrun::Limits;

/// Gets the externally computed values; true if the provider did what the case expects.
pub type Call = fn(&[u8]) -> bool;

pub type Timed = Box<dyn FnMut(&[u8]) -> bool>;

/// As PQKeep runs age and OpenPGP today.
const FILE: Limits = Limits::kib(512, 4096);
/// As PQKeep runs AES-GCM today.
const AEAD: Limits = Limits::kib(64, 64);

pub struct Bench {
    pub label: &'static str,
    pub rounds: u32,
    pub guard: Limits,
    pub call: Timed,
}

pub struct Algorithm {
    pub guard: Limits,
    pub null: Call,
    pub cases: Vec<(&'static str, Call)>,
    /// Called outside the locked memory, before every variant.
    pub prepare: fn(),
    pub emit: fn(&str, &[u8]) -> Vec<u8>,
}

/// The whole Argon2 memory inside the locked region.
const fn kdf(memory_kib: u32) -> Limits {
    Limits::kib(256, memory_kib as usize + 1024)
}

fn no_files(_: &str, _: &[u8]) -> Vec<u8> {
    panic!("no files")
}

fn age() -> Algorithm {
    Algorithm {
        guard: FILE,
        null: age_file::null,
        cases: vec![
            ("encrypt", age_file::encrypt),
            ("decrypt", age_file::decrypt),
            ("damaged", age_file::damaged),
            ("empty-chunk", age_file::empty_chunk),
            ("bad-mac", age_file::bad_mac),
        ],
        prepare: age_file::prepare,
        emit: |_, external| {
            let mut out = Vec::new();
            assert!(age_file::encrypt_to(external, PLAIN_LEN, &mut out));
            out
        },
    }
}

fn openpgp() -> Algorithm {
    Algorithm {
        guard: FILE,
        null: pgp_file::null,
        cases: vec![
            ("encrypt", pgp_file::encrypt),
            ("decrypt", pgp_file::decrypt),
            ("damaged", pgp_file::damaged),
            ("sign", pgp_file::sign),
        ],
        prepare: || {},
        emit: |what, external| {
            let mut out = Vec::new();
            match what {
                "certificate" => out = pgp_file::certificate(),
                "file" => assert!(pgp_file::encrypt_to(external, PLAIN_LEN, &mut out)),
                "signature" => assert!(pgp_file::sign_to(PLAIN_LEN, &mut out)),
                _ => panic!("certificate|file|signature"),
            }
            out
        },
    }
}

pub fn find(name: &str) -> Algorithm {
    let sized = |memory_kib, call: Call| Algorithm {
        guard: kdf(memory_kib),
        null: argon::null,
        cases: vec![("success", call)],
        prepare: || {},
        emit: no_files,
    };
    let argon = |call| sized(argon::MEMORY_KIB, call);
    let single = |null, cases, emit| Algorithm {
        guard: FILE,
        null,
        cases,
        prepare: || {},
        emit,
    };
    match name {
        "aes-gcm" => Algorithm {
            guard: AEAD,
            null: |_| aes_gcm::null(4096),
            cases: vec![
                ("success", |_| aes_gcm::success(4096)),
                ("wrong-tag", aes_gcm::wrong_tag),
            ],
            prepare: || {},
            emit: no_files,
        },
        "ml-kem-768" => Algorithm {
            guard: FILE,
            null: ml_kem::null,
            cases: vec![("success", ml_kem::success), ("rejected", ml_kem::rejected)],
            prepare: || {},
            emit: no_files,
        },
        "argon2id-p1" => argon(argon::success::<1>),
        "argon2id-p4" if cfg!(not(feature = "parallel")) => argon(argon::success::<4>),
        "argon2id-p4-threads" if cfg!(feature = "parallel") => argon(argon::success::<4>),
        // PQKeep's two profiles.
        "argon2id-256m" => sized(1 << 18, argon::large::<{ 1 << 18 }, 3>),
        "argon2id-1g" => sized(1 << 20, argon::large::<{ 1 << 20 }, 4>),
        "hkdf-hmac" => single(
            single::hkdf_null,
            vec![("success", single::hkdf), ("wrong-mac", single::wrong_mac)],
            no_files,
        ),
        "x25519" => single(
            single::x25519_null,
            vec![("success", single::x25519)],
            no_files,
        ),
        "ed25519" => single(
            single::ed25519_null,
            vec![("success", single::ed25519)],
            no_files,
        ),
        "ml-dsa-65" => single(
            single::ml_dsa_null,
            vec![("success", single::ml_dsa)],
            |_, _| single::ml_dsa_signature(),
        ),
        "base64-json" => single(
            single::codec_null,
            vec![
                ("encode", single::encode),
                ("decode", single::decode),
                ("damaged", single::decode_damaged),
            ],
            no_files,
        ),
        "age-pq" => age(),
        "openpgp-pqc" => openpgp(),
        _ => panic!("unknown algorithm, or built with the wrong features"),
    }
}

type Encrypt = fn(&[u8], usize, &mut Vec<u8>) -> bool;
type Decrypt = fn(&[u8], &[u8], usize) -> bool;

/// 64 MiB shows whether the locked heap is enough for files of any size.
fn files(external: &[u8], encrypt: Encrypt, decrypt: Decrypt) -> Vec<Bench> {
    let mut out = Vec::new();
    for (labels, len, rounds) in [
        (["encrypt 1 MiB", "decrypt 1 MiB"], 1 << 20, 10),
        (["encrypt 64 MiB", "decrypt 64 MiB"], 64 << 20, 1),
    ] {
        let mut file = Vec::new();
        assert!(encrypt(external, len, &mut file));
        // Capacity is there, so that writing never allocates inside the locked heap.
        let mut target = Vec::with_capacity(file.len() + 65536);
        out.push(Bench {
            label: labels[0],
            rounds,
            guard: FILE,
            call: Box::new(move |external| {
                target.clear();
                encrypt(external, len, &mut target)
            }),
        });
        out.push(Bench {
            label: labels[1],
            rounds,
            guard: FILE,
            call: Box::new(move |external| decrypt(external, &file, len)),
        });
    }
    out
}

/// Realistic sizes for timing.
pub fn benches(name: &str, external: &[u8]) -> Vec<Bench> {
    let aead = |label, len, rounds| {
        let mut buf = vec![0u8; len];
        Bench {
            label,
            rounds,
            guard: AEAD,
            call: Box::new(move |_| aes_gcm::seal_in(&mut buf)),
        }
    };
    let argon = |label, memory_kib, passes, lanes| Bench {
        label,
        rounds: 1,
        guard: kdf(memory_kib),
        call: Box::new(move |_| argon::derive(memory_kib, passes, lanes, &mut [0u8; 32])),
    };
    let single = |label, rounds, call: Call| Bench {
        label,
        rounds,
        guard: FILE,
        call: Box::new(call),
    };
    match name {
        "aes-gcm" => vec![aead("4096", 4096, 2000), aead("1048576", 1 << 20, 100)],
        "ml-kem-768" => vec![Bench {
            label: "keygen+encaps+decaps",
            rounds: 1000,
            guard: FILE,
            call: Box::new(ml_kem::success),
        }],
        "argon2id-p1" => vec![argon("64 MiB, t=3", 65536, 3, 1)],
        "argon2id-256m" => vec![argon("256 MiB, t=3", 1 << 18, 3, 1)],
        "argon2id-1g" => vec![argon("1 GiB, t=4", 1 << 20, 4, 1)],
        "hkdf-hmac" => vec![single("extract+expand+verify", 200, single::hkdf)],
        "x25519" => vec![single("exchange", 200, single::x25519)],
        "ed25519" => vec![single("sign", 200, single::ed25519)],
        "ml-dsa-65" => vec![single("key from seed+sign", 100, single::ml_dsa)],
        "base64-json" => vec![single("encode 32 bytes", 200, single::encode)],
        "age-pq" => files(
            external,
            |e, len, out| age_file::encrypt_to(e, len, out),
            age_file::decrypt_file,
        ),
        "openpgp-pqc" => files(
            external,
            |e, len, out| pgp_file::encrypt_to(e, len, out),
            |_, file, len| pgp_file::decrypt_file(file, len),
        ),
        _ => vec![argon("64 MiB, t=3", 65536, 3, 4)],
    }
}
