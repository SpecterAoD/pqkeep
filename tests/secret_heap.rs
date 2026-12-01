//! DE: Heap-Bereich (#384): Kopien aus einem Aufruf liegen nur im gesperrten Bereich (Kontrolle: Treffer, solange der
//! Aufruf läuft) und sind danach weg. Voll gelaufene Bereiche und liegen gebliebene Zuweisungen beenden den Prozess,
//! ein Panic wird gemeldet. Ein Test pro Datei für den Speicherteil, da der Speicher prozessweit ist.
//! EN: Heap region (#384): copies from a call lie only in the locked region (control: hits while the call runs) and are
//! gone afterwards. A full region and allocations left behind end the process, a panic is reported. One test per file
//! for the memory part since memory is process-wide.

// DE: Tests dürfen unwrap/expect nutzen. EN: Tests may use unwrap/expect.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::cast_possible_truncation,
    clippy::panic
)]
#![cfg(any(target_os = "linux", windows))]

mod common;

use common::residue::scan;
use pqkeep_platform::secret_heap::{self, SecretAlloc};
use pqkeep_platform::secret_stack;
use std::hint::black_box;
#[cfg(unix)]
use std::os::unix::process::ExitStatusExt;
use std::sync::atomic::{AtomicU8, Ordering};

#[global_allocator]
static ALLOC: SecretAlloc = SecretAlloc;

const CHILD: &str = "PQKEEP_SECRET_HEAP_CHILD";
/// DE: 0 = Start, 1 = Muster liegt im Bereich, 2 = Messung fertig. EN: 0 = start, 1 = pattern in region, 2 = measured.
static PHASE: AtomicU8 = AtomicU8::new(0);

fn wait_for(phase: u8) {
    while PHASE.load(Ordering::Acquire) < phase {
        std::thread::yield_now();
    }
}

/// DE: Das Muster entsteht erst im Aufruf aus Zahlen, nie als Feld im Programm. EN: The pattern is built from numbers in the call.
fn pattern_byte(i: usize) -> u8 {
    0x5A ^ (i as u8).wrapping_mul(11)
}

fn needle() -> Vec<u8> {
    (0..16).map(|i| !pattern_byte(i)).collect()
}

#[test]
fn copies_stay_in_the_locked_region_and_are_gone_afterwards() {
    let needle = needle();
    // DE: Positivkontrolle des Suchers: eine absichtliche Kopie im normalen Heap wird außerhalb gesperrter Seiten gefunden.
    // EN: Positive control of the scanner: a deliberate copy in the normal heap is found outside locked pages.
    let mut control: Vec<u8> = (0..16).map(pattern_byte).collect();
    let seen = scan(&[&needle]).remove(0);
    assert!(
        seen.open >= 1,
        "the scanner does not see a normal heap copy"
    );
    // DE: Vor dem Freigeben überschreiben, sonst bliebe die Kontrolle als Rest im Heap. EN: Overwrite before freeing.
    control.fill(0);
    drop(black_box(control));

    let worker = std::thread::spawn(|| {
        secret_stack::run(secret_stack::sizes::AEAD_KIB, || {
            secret_heap::scope(256, || {
                let data: Vec<u8> = (0..16).map(pattern_byte).collect();
                black_box(&data);
                PHASE.store(1, Ordering::Release);
                wait_for(2);
                black_box(&data);
                data.len()
            })
            .expect("heap scope (RLIMIT_MEMLOCK?)")
        })
        .expect("secret stack")
    });
    wait_for_start();
    let during = scan(&[&needle]).remove(0);
    PHASE.store(2, Ordering::Release);
    assert_eq!(worker.join().unwrap(), 16);
    let after = scan(&[&needle]).remove(0);
    assert!(
        during.locked >= 1,
        "no live copy seen in the locked region: {during:?}"
    );
    assert_eq!(
        during.open, 0,
        "copy outside locked pages: {:?}",
        during.places
    );
    assert_eq!(after.locked + after.open, 0, "copy left behind: {after:?}");
}

fn wait_for_start() {
    wait_for(1);
}

fn child_status(test: &str, mode: &str) -> std::process::Output {
    std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", test, "--nocapture", "--test-threads=1"])
        .env(CHILD, mode)
        .output()
        .unwrap()
}

fn in_child(mode: &str) -> bool {
    std::env::var(CHILD).is_ok_and(|v| v == mode)
}

fn assert_killed(out: &std::process::Output, what: &str) {
    assert!(!out.status.success(), "{what} did not end the process");
    #[cfg(unix)]
    assert!(
        out.status.signal().is_some(),
        "{what}: expected termination by a signal, got {:?}",
        out.status
    );
}

#[test]
fn a_full_region_ends_the_process() {
    if in_child("full") {
        let _ = secret_heap::scope(64, || black_box(vec![1u8; 1 << 20]).len());
        return;
    }
    assert_killed(
        &child_status("a_full_region_ends_the_process", "full"),
        "exhaustion",
    );
}

#[test]
fn an_allocation_left_alive_ends_the_process() {
    if in_child("leak") {
        let _ = secret_heap::scope(64, || {
            let leaked: &'static mut u64 = Box::leak(Box::new(7u64));
            black_box(leaked);
        });
        return;
    }
    assert_killed(
        &child_status("an_allocation_left_alive_ends_the_process", "leak"),
        "a leaked allocation",
    );
}

#[test]
fn a_panic_with_the_default_hook_is_reported() {
    if in_child("panic") {
        let _ = secret_heap::scope(64, || -> u8 { panic!("boom {}", black_box(1)) });
        return;
    }
    let out = child_status("a_panic_with_the_default_hook_is_reported", "panic");
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(101), "{err}");
    // DE: Die Meldung kam im Bereich vom Standard-Hook; `resume_unwind` ruft ihn nicht noch einmal.
    // EN: The standard hook printed the message inside the region; `resume_unwind` does not call it again.
    assert!(err.contains("boom 1"), "{err}");
}

#[test]
fn measured_demand_fits_the_recommended_sizes() {
    use pqkeep_platform::secret_heap::sizes;
    let fits = |kib: usize, high_water: usize| high_water * 2 <= kib * 1024;
    let seed = [9u8; 32];
    let (_, dsa) = secret_heap::scope_probed(sizes::DSA_KIB, || {
        use ml_dsa::{MlDsa87, SigningKey, signature::Signer};
        let key = SigningKey::<MlDsa87>::from_seed(&ml_dsa::Seed::try_from(&seed[..]).unwrap());
        let signature: ml_dsa::Signature<MlDsa87> = key.sign(b"message");
        signature.encode().len()
    })
    .expect("heap scope (RLIMIT_MEMLOCK?)");
    assert!(fits(sizes::DSA_KIB, dsa.high_water), "{dsa:?}");

    let (_, aead) = secret_heap::scope_probed(sizes::AEAD_KIB, || {
        use aes_gcm::{Aes256Gcm, KeyInit, aead::Aead};
        let cipher = Aes256Gcm::new(&[3u8; 32].into());
        let sealed = cipher.encrypt(&[1u8; 12].into(), &[1u8; 4096][..]).unwrap();
        cipher
            .decrypt(&[1u8; 12].into(), &sealed[..])
            .unwrap()
            .len()
    })
    .expect("heap scope");
    assert!(fits(sizes::AEAD_KIB, aead.high_water), "{aead:?}");

    let memory_kib = 8192;
    let derive = || {
        let mut out = [0u8; 32];
        let params = argon2::Params::new(memory_kib, 1, 1, Some(32)).unwrap();
        argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
            .hash_password_into(b"passphrase-passphrase", b"saltsaltsaltsalt", &mut out)
            .unwrap();
        out[0]
    };
    // DE: Den Thread-Pool von rayon vor dem Bereich starten (siehe Moduldoku). EN: Start rayon's pool before the region.
    derive();
    let (_, kdf) =
        secret_heap::scope_probed(sizes::kdf_kib(memory_kib as usize), derive).expect("heap scope");
    assert!(kdf.high_water >= memory_kib as usize * 1024, "{kdf:?}");
    assert!(
        kdf.high_water <= sizes::kdf_kib(memory_kib as usize) * 1024,
        "{kdf:?}"
    );
}
