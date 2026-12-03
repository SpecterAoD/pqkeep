//! DE: Geheimstack (#383): Auf dem Stack des aufrufenden Threads bleibt nach einem Aufruf über den Geheimstack keine
//! Kopie des Schlüssels (Kontrolle: ein während der Messung lebender Schlüssel), und ein zu kleiner Stack endet abrupt
//! statt still. Ein Test pro Datei für den Speicherteil, da der Speicher prozessweit ist.
//! EN: Secret stack (#383): after a call through the secret stack, no copy of the key stays on the calling thread's
//! stack (control: a key kept live during measurement), and an undersized stack ends abruptly instead of silently.

// DE: Tests dürfen unwrap/expect nutzen. EN: Tests may use unwrap/expect.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::cast_possible_truncation
)]
#![cfg(any(target_os = "linux", windows))]

mod common;

use common::residue::{StackProbe, inverted};
use pqkeep_platform::secret_stack::{self, sizes};
use std::hint::black_box;

const PATTERN: usize = 16;
const CHILD: &str = "PQKEEP_SECRET_STACK_CHILD";

/// DE: Legt den Schlüssel absichtlich im eigenen Stack-Rahmen ab (durch `black_box` im Speicher gehalten, wie ein
/// Anbieter mit Stack-Temporären) – so ist die Kontrolle unabhängig davon, was die Bibliothek selbst auf dem Stack lässt.
/// EN: Deliberately leaves the key in its own stack frame (kept in memory by `black_box`, like a provider with stack temporaries) –
/// so the control does not depend on what the library itself leaves on the stack.
#[inline(never)]
fn plant_key(key: &[u8; 32]) {
    let mut slot = [0u8; 256];
    slot[..key.len()].copy_from_slice(key);
    black_box(&mut slot);
}

/// DE: Schlüssel entsteht erst im Aufruf, damit er nie auf dem Stack des Aufrufers liegt.
/// EN: The key is created inside the call so it never lives on the caller's stack.
#[inline(never)]
fn with_fresh_key<R>(f: impl FnOnce(&[u8; 32]) -> R) -> R {
    let mut key: [u8; 32] = std::array::from_fn(|i| 0xC0 ^ (i as u8).wrapping_mul(7));
    plant_key(&key);
    let result = f(black_box(&key));
    // DE: Die Kontrolle misst einen lebenden Frame, keine zufällig erhaltenen Rückstände.
    // EN: The control measures a live frame, not accidentally surviving residue.
    black_box(&mut key);
    result
}

/// DE: Unmittelbare AES-GCM-Rechnung ohne `hardened::run`: Das AEAD von `PQKeep` nutzt ihn seit #386 Schritt 3 selbst, und
/// verschachtelt geht das unter Windows nicht (der Thread ist schon ein Fiber).
/// EN: Direct AES-GCM computation without `hardened::run`: PQKeep's AEAD uses it itself since #386 step 3, and nesting
/// does not work on Windows (the thread already is a fiber).
fn seal_with_key(key: &[u8; 32]) -> usize {
    use aes_gcm::ProtectedAes256Gcm;
    use aes_gcm::aead::AeadInOut;
    let mut gcm = ProtectedAes256Gcm::default();
    gcm.initialize(black_box(key)).expect("initialize");
    let mut buf = *b"plaintext";
    let tag = gcm
        .encrypt_inout_detached(&[0u8; 12].into(), b"aad", (&mut buf[..]).into())
        .expect("encrypt");
    black_box(&buf);
    buf.len() + tag.len()
}

fn seal_with_fresh_key() -> usize {
    with_fresh_key(seal_with_key)
}

fn key_prefix() -> Vec<u8> {
    let key: [u8; 32] = std::array::from_fn(|i| 0xC0 ^ (i as u8).wrapping_mul(7));
    inverted(&key[..PATTERN])
}

/// DE: Mehrere Rahmen tiefer aufrufen, damit die Suche die Rahmen des Aufrufs nicht überschreibt.
/// EN: Call several frames deeper so that the search does not overwrite the call's frames.
fn deep<R>(levels: usize, f: impl FnOnce() -> R) -> R {
    if levels == 0 {
        return f();
    }
    let mut pad = [0u8; 2048];
    black_box(&mut pad);
    let result = deep(levels - 1, f);
    black_box(&pad);
    result
}

#[test]
fn no_key_copy_stays_on_the_callers_stack() {
    // DE: Das Muster entsteht auf diesem Thread, die Prüfungen laufen auf frischen Threads. Reihenfolge: erst die
    //     eigentliche Prüfung, dann die Kontrolle – freigegebene Thread-Stacks werden wiederverwendet, und Reste der
    //     Kontrolle dürfen die Prüfung nicht verfälschen.
    // EN: The pattern is created on this thread, the checks run on fresh threads. Order: the real check first, then
    //     the control – released thread stacks are reused, and leftovers of the control must not skew the check.
    let needle = key_prefix();
    let direct = needle.clone();
    std::thread::spawn(move || {
        let mut probe = StackProbe::new();
        let len = deep(6, || {
            secret_stack::run(sizes::AEAD_KIB, || black_box(seal_with_fresh_key()))
                .expect("secret stack")
        });
        assert!(len > 0);
        assert_eq!(
            probe.count(&needle),
            0,
            "a key copy stayed on the caller's stack"
        );
    })
    .join()
    .unwrap();
    std::thread::spawn(move || {
        let mut probe = StackProbe::new();
        // DE: Nach AEAD, aber noch im lebenden Schlüsselframe messen; die Suche darf ihn nicht überschreiben.
        // EN: Measure after AEAD inside the live key frame; scanning cannot overwrite it.
        let hits = deep(6, || {
            with_fresh_key(|key| {
                black_box(seal_with_key(key));
                assert!(
                    key[..PATTERN]
                        .iter()
                        .zip(&direct)
                        .all(|(byte, expected)| !byte == *expected),
                    "live control or inverted needle changed"
                );
                #[cfg(target_os = "linux")]
                probe.assert_covers(key);
                probe.count(&direct)
            })
        });
        assert!(
            hits >= 1,
            "the probe does not see the live direct-call control ({hits})"
        );
    })
    .join()
    .unwrap();
}

#[allow(clippy::unnecessary_wraps)]
fn recurse(depth: usize) -> usize {
    let mut frame = [0u8; 1024];
    frame[depth % 1024] = black_box(depth as u8);
    black_box(&mut frame);
    let inner = if depth == 0 {
        0
    } else {
        recurse(black_box(depth - 1))
    };
    inner + usize::from(frame[(depth + 1) % 1024]) + usize::from(black_box(frame[depth % 1024]))
}

#[test]
fn overflow_ends_abruptly_in_a_child_process() {
    if std::env::var_os(CHILD).is_some() {
        // DE: Kindprozess: 16 KiB Stack, 1000 Rahmen à 1 KiB – muss an der Guard-Page enden.
        let _ = secret_stack::run(secret_stack::MIN_KIB, || {
            black_box(recurse(black_box(1000)))
        });
        return;
    }
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "overflow_ends_abruptly_in_a_child_process",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CHILD, "1")
        .output()
        .unwrap()
        .status;
    assert!(
        !status.success(),
        "an overflow of the secret stack was not fatal"
    );
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        assert!(
            status.signal().is_some(),
            "expected termination by a signal, got {status:?}"
        );
    }
}
