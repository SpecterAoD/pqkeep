//! DE: Grenzen der Gültigkeitsregeln (#499): Ende, Uhrabweichung, Widerrufszeitpunkt, strengster Widerruf.
//! EN: Bounds of the validity rules (#499): end, clock skew, revocation time, strictest revocation.

use pgp::packet::KeyFlags;

use super::pgp_validity::{Problem, Revocation, SKEW, Validity, strictest};

const CREATED: u64 = 1_000_000;
const END: u64 = CREATED + 10_000;
const LATER: u64 = END + 1_000_000;

fn validity(end: Option<u64>, revocation: Revocation) -> Validity {
    Validity {
        created: CREATED,
        bound: CREATED,
        end,
        revocation,
        flags: KeyFlags::default(),
    }
}

#[test]
fn a_key_ends_exactly_at_its_expiry() {
    let key = validity(Some(END), Revocation::No);
    assert_eq!(key.now(END - 1), Ok(()));
    assert_eq!(key.now(END), Err(Problem::Expired));
    assert_eq!(key.at(END - 1, LATER), Ok(()));
    assert_eq!(key.at(END, LATER), Err(Problem::Expired));
    assert_eq!(validity(None, Revocation::No).now(u64::MAX - SKEW), Ok(()));
}

#[test]
fn clock_skew_is_accepted_only_up_to_the_limit() {
    let key = validity(None, Revocation::No);
    assert_eq!(key.now(CREATED - SKEW), Ok(()));
    assert_eq!(key.now(CREATED - SKEW - 1), Err(Problem::Early));
    assert_eq!(key.at(CREATED - SKEW, LATER), Ok(()));
    assert_eq!(key.at(CREATED - SKEW - 1, LATER), Err(Problem::Early));
    let mut rebound = validity(None, Revocation::No);
    rebound.bound = LATER;
    assert_eq!(rebound.now(LATER - SKEW), Ok(()));
    assert_eq!(rebound.now(LATER - SKEW - 1), Err(Problem::Early));
    assert_eq!(
        rebound.at(CREATED, LATER - SKEW - 1),
        Err(Problem::Early),
        "self-signature from the future"
    );
}

#[test]
fn a_revocation_counts_from_its_own_time() {
    let key = validity(None, Revocation::From(END));
    assert_eq!(key.at(END - 1, LATER), Ok(()));
    assert_eq!(key.at(END, LATER), Err(Problem::Revoked));
    assert_eq!(key.now(LATER), Err(Problem::Revoked));
    let key = validity(None, Revocation::Always);
    assert_eq!(key.at(CREATED, LATER), Err(Problem::Revoked));
}

#[test]
fn the_strictest_revocation_wins_in_any_order() {
    use Revocation::{Always, From, No};
    for (a, b, expected) in [
        (No, No, No),
        (No, From(5), From(5)),
        (From(5), From(7), From(5)),
        (From(5), Always, Always),
        (No, Always, Always),
    ] {
        assert_eq!(strictest(a, b), expected);
        assert_eq!(strictest(b, a), expected);
    }
}
