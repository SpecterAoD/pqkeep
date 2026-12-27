//! Bounds of the validity rules (#499): end, clock skew, revocation time, strictest revocation.

use std::num::NonZero;

use pgp::packet::{KeyFlags, SubpacketData};
use pgp::types::ExpirationDuration;

use super::pgp_fixture::{ago, direct, key, with_direct};
use super::pgp_validity::{Made, Problem, Revocation, SKEW, Validity, made, primary, strictest};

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

/// Which of two self-signatures counts, seen from `now`: up to the skew the newer one, even if it
/// will lapse later.
#[test]
fn the_newer_self_signature_counts_up_to_the_clock_skew() {
    let (key, old, new) = (key(), ago(100), ago(50));
    let lapses = ExpirationDuration::from_secs(NonZero::new(1_000).unwrap());
    for extra in [vec![], vec![SubpacketData::SignatureExpirationTime(lapses)]] {
        let lapsing = !extra.is_empty();
        let both = vec![direct(&key, old, vec![]), direct(&key, new, extra)];
        let public = with_direct(&key, both);
        let bound = |now| primary(&public, now).unwrap().bound;
        let (old, new) = (u64::from(old), u64::from(new));
        assert_eq!(bound(new - SKEW - 1), old);
        assert_eq!(bound(new - SKEW), new);
        assert_eq!(bound(new + 999), new);
        assert_eq!(bound(new + 1_000), if lapsing { old } else { new });
    }
}

#[test]
fn a_document_signature_may_be_ahead_by_the_clock_skew() {
    let at = ago(50);
    let signature = direct(&key(), at, vec![]);
    let at = u64::from(at);
    assert_eq!(made(&signature, at - SKEW), Made::At(at));
    assert_eq!(made(&signature, at - SKEW - 1), Made::Implausible);
}
