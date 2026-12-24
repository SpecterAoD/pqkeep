//! DE: Rückstandstest AEAD mit Stack (#386 Schritt 3): Nach `aead::seal` und `aead::open` über die echten Pfade liegt
//! weder ein Präfix des Schlüssels (zugleich Rundenschlüssel 0) noch des Klartexts auf dem Stack des aufrufenden Threads
//! oder sonst außerhalb gesperrter Seiten. Schlüssel und Klartext liegen wie im Programm in `SecretBytes`. Kontrolle:
//! eine absichtlich lebende Stack-Kopie muss gefunden werden. Ein Test pro Datei, da der Speicher prozessweit ist.
//! EN: AEAD residue test including the stack (#386 step 3): after `aead::seal` and `aead::open` through the real paths,
//! neither a key prefix (also round key 0) nor a plaintext prefix lies on the calling thread's stack or anywhere else
//! outside locked pages. Key and plaintext live in `SecretBytes` as in the program. Control: a deliberately live stack
//! copy must be found. One test per file because memory is process-wide.

// DE: Tests dürfen unwrap/expect nutzen. EN: Tests may use unwrap/expect.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::cast_possible_truncation
)]

#[path = "../../secretrun/tests/common/mod.rs"]
mod common;

use common::residue::{StackProbe, scan};
use pqkeep_container::crypto::{SecretBytes, aead};
use std::hint::black_box;

const PATTERN: usize = 16;
const KEY: (u8, u8) = (0xC3, 11);
const PLAIN: (u8, u8) = (0x2E, 9);

fn byte(base: u8, step: u8, i: usize) -> u8 {
    base ^ (i as u8).wrapping_mul(step)
}

/// DE: Muster direkt in gesperrten Speicher schreiben (byteweise, keine Stack-Kopie). EN: Write the pattern straight into locked memory.
fn locked((base, step): (u8, u8), len: usize) -> SecretBytes {
    let mut out = SecretBytes::zeroed(len).expect("lock (RLIMIT_MEMLOCK?)");
    for (i, b) in out.expose_mut().iter_mut().enumerate() {
        *b = byte(base, step, i);
    }
    out
}

/// DE: Direkt invertiert erzeugen; das Muster selbst darf nie im Heap liegen. EN: Built inverted; the raw pattern must never sit in the heap.
fn needle((base, step): (u8, u8)) -> Vec<u8> {
    (0..PATTERN).map(|i| !byte(base, step, i)).collect()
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

fn seal_and_open(key: &SecretBytes, plain: &SecretBytes) -> SecretBytes {
    let sealed = aead::seal(key.expose(), plain.expose(), b"aad").expect("seal");
    let opened = aead::open(key.expose(), &sealed.nonce, &sealed.ciphertext, b"aad").expect("open");
    assert_eq!(opened.expose(), plain.expose(), "round trip");
    opened
}

/// DE: Kontrolle: Schlüsselpräfix absichtlich in einem lebenden Rahmen. EN: Control: key prefix deliberately in a live frame.
#[inline(never)]
fn live_copy(key: &SecretBytes, probe: &mut StackProbe, needle: &[u8]) -> usize {
    let mut slot = [0u8; 256];
    slot[..PATTERN].copy_from_slice(&key.expose()[..PATTERN]);
    black_box(&mut slot);
    let hits = probe.count(needle);
    black_box(&mut slot);
    hits
}

#[test]
fn aead_leaves_no_key_or_plaintext_outside_locked_memory() {
    let (key_needle, plain_needle) = (needle(KEY), needle(PLAIN));
    let report = std::thread::spawn(move || {
        let mut probe = StackProbe::new();
        let key = locked(KEY, aead::KEY_LEN);
        let plain = locked(PLAIN, 4096);
        let opened = deep(6, || seal_and_open(&key, &plain));
        let stack = [probe.count(&key_needle), probe.count(&plain_needle)];
        let heap = scan(&[&key_needle, &plain_needle]);
        drop((key, plain, opened));
        (
            stack,
            heap.iter()
                .map(|h| (h.open, h.places.clone()))
                .collect::<Vec<_>>(),
        )
    })
    .join()
    .unwrap();
    let control = std::thread::spawn(move || {
        let mut probe = StackProbe::new();
        let key = locked(KEY, aead::KEY_LEN);
        deep(6, || live_copy(&key, &mut probe, &needle(KEY)))
    })
    .join()
    .unwrap();
    assert!(
        control >= 1,
        "the probe does not see a live stack copy ({control})"
    );
    let (stack, heap) = report;
    assert_eq!(stack, [0, 0], "key/plaintext copies on the caller's stack");
    assert!(
        heap.iter().all(|(open, _)| *open == 0),
        "key/plaintext outside locked memory: {heap:?}"
    );
}
