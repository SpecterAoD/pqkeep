//! DE: Tests des Sperrkontingents (#456). EN: Lock quota tests (#456).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::{MARGIN, current, ledger, require, reserve, target};
use std::sync::{Mutex, MutexGuard, PoisonError};

// DE: Die Tests mit großen Reservierungen laufen nacheinander, damit Schwellen eindeutig bleiben.
// EN: Tests with large reservations run one after another so that thresholds stay unambiguous.
static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(PoisonError::into_inner)
}

#[test]
fn target_without_reservations_has_no_margin() {
    assert_eq!(
        target(200 << 10, 16 << 20, 0),
        Some((200 << 10) + (16 << 20))
    );
}

#[test]
fn target_counts_lasting_need_reservations_and_margin() {
    assert_eq!(
        target(200 << 10, 16 << 20, 3 << 20),
        Some((200 << 10) + (16 << 20) + (3 << 20) + MARGIN)
    );
}

#[test]
fn target_overflow_is_refused() {
    assert_eq!(target(usize::MAX, 0, 1), None);
    assert_eq!(target(1, usize::MAX, 0), None);
    assert_eq!(target(1, 0, usize::MAX), None);
}

// DE: Zwei gleichzeitige Reservierungen heben das Minimum zusammen an, nicht nur um die größere.
// EN: Two concurrent reservations raise the minimum together, not just by the larger one.
#[test]
fn concurrent_reservations_are_summed_in_the_working_set() {
    let _serial = serial();
    let first = reserve(8 << 20).unwrap();
    let second = reserve(8 << 20).unwrap();
    let (min, _) = current().unwrap();
    assert!(
        min >= (16 << 20) + MARGIN,
        "minimum {min} below both reservations"
    );
    drop((first, second));
}

#[test]
fn growing_a_reservation_raises_the_minimum() {
    let _serial = serial();
    let mut quota = reserve(1 << 20).unwrap();
    quota.grow_to(24 << 20).unwrap();
    let (min, _) = current().unwrap();
    assert!(
        min >= (24 << 20) + MARGIN,
        "minimum {min} below the grown reservation"
    );
    quota.grow_to(1 << 20).unwrap();
    assert_eq!(
        quota.bytes,
        24 << 20,
        "shrinking via grow_to must not happen"
    );
}

// DE: Nach der Rückgabe sinkt das Minimum wieder; es wächst nicht mit jedem Aufruf (andere Tests halten weit weniger).
// EN: After returning, the minimum drops again; it does not grow with every call (other tests hold far less).
#[test]
fn returning_a_reservation_lowers_the_minimum_again() {
    let _serial = serial();
    let quota = reserve(96 << 20).unwrap();
    let (raised, _) = current().unwrap();
    assert!(raised >= 96 << 20, "minimum {raised} not raised");
    drop(quota);
    let (lowered, _) = current().unwrap();
    assert!(
        lowered < 64 << 20,
        "minimum {lowered} stayed high after return"
    );
}

// DE: Der Zähler führt jede aktive Reservierung und gibt sie wieder frei (andere Tests halten weit weniger).
// EN: The counter tracks every active reservation and releases it again (other tests hold far less).
#[test]
fn the_counter_tracks_active_reservations() {
    let _serial = serial();
    let quota = reserve(80 << 20).unwrap();
    assert!(
        ledger().reserved >= 80 << 20,
        "active reservation not counted"
    );
    drop(quota);
    assert!(
        ledger().reserved < 40 << 20,
        "returned reservation still counted"
    );
}

// DE: Der dauerhafte Bedarf der Seitensperren bleibt erhalten, wenn Reservierungen zurückkommen (Rückschritt aus #456).
// EN: The lasting need of page locks is kept when reservations are returned (regression found in #456).
#[test]
fn returning_a_reservation_keeps_the_lasting_need() {
    let _serial = serial();
    require(40 << 20).unwrap();
    let quota = reserve(8 << 20).unwrap();
    drop(quota);
    let (min, _) = current().unwrap();
    assert!(min >= 40 << 20, "minimum {min} fell below the lasting need");
    assert!(ledger().lasting >= 40 << 20);
}
