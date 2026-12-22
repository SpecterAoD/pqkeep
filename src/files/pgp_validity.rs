//! DE: Ablauf und Widerruf von `OpenPGP`-Schlüsseln (#499). rPGP prüft die Selbstsignaturen nur kryptografisch;
//!     hier zählt die neueste gültige Selbstsignatur (nicht aus der Zukunft, eigene Laufzeit nicht abgelaufen),
//!     unabhängig von der Reihenfolge in der Datei. Reine Funktionen mit übergebener Zeit. Der Widerruf
//!     einzelner Benutzerkennungen wird nicht ausgewertet.
//! EN: Expiry and revocation of `OpenPGP` keys (#499). rPGP checks self-signatures only cryptographically; here
//!     the newest valid self-signature counts (not from the future, own lifetime not over), whatever the order in
//!     the file. Pure functions taking the time as an argument. Revocations of single user IDs are not evaluated.

use std::cmp::Reverse;

use pgp::composed::{SignedPublicKey, SignedPublicSubKey};
use pgp::packet::{KeyFlags, RevocationCode, Signature, SignatureType};
use pgp::types::{ExpirationDuration, KeyDetails};

/// DE/EN: Zulässige Uhrabweichung für Zeitpunkte in der Zukunft / accepted clock skew for future times.
pub(super) const SKEW: u64 = 300;

/// DE/EN: Warum ein Schlüssel zu einem Zeitpunkt nicht gilt / why a key is not valid at a time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Problem {
    Revoked,
    Expired,
    /// DE/EN: Noch nicht gültig / not valid yet.
    Early,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Revocation {
    No,
    /// DE/EN: Ersetzt oder stillgelegt: ältere Signaturen gelten weiter / superseded or retired: older signatures stay.
    From(u64),
    /// DE/EN: Kompromittiert, ohne oder mit unbekanntem Grund / compromised, no or unknown reason.
    Always,
}

/// DE: Gültigkeit eines Primär- oder Unterschlüssels laut neuester Selbstsignatur.
/// EN: Validity of a primary key or subkey per its newest self-signature.
#[derive(Clone, Debug)]
pub(super) struct Validity {
    pub(super) created: u64,
    /// DE/EN: Zeitpunkt der neuesten Selbstsignatur / time of the newest self-signature.
    pub(super) bound: u64,
    pub(super) end: Option<u64>,
    pub(super) revocation: Revocation,
    pub(super) flags: KeyFlags,
}

fn secs(signature: &Signature) -> Option<u64> {
    signature.created().map(|t| u64::from(t.as_secs()))
}

fn end(start: u64, lasting: Option<ExpirationDuration>) -> Option<u64> {
    lasting
        .and_then(ExpirationDuration::as_secs)
        .map(|s| start + u64::from(s))
}

fn earliest(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    a.into_iter().chain(b).min()
}

fn revocation(signature: &Signature) -> Revocation {
    match (signature.revocation_reason_code(), secs(signature)) {
        (Some(RevocationCode::KeySuperseded | RevocationCode::KeyRetired), Some(at)) => {
            Revocation::From(at)
        }
        _ => Revocation::Always,
    }
}

/// DE: Der strengste Widerruf gewinnt; eine spätere Selbstsignatur hebt ihn nicht auf.
/// EN: The strictest revocation wins; a later self-signature does not undo it.
pub(super) fn strictest(a: Revocation, b: Revocation) -> Revocation {
    match (a, b) {
        (Revocation::Always, _) | (_, Revocation::Always) => Revocation::Always,
        (Revocation::From(a), Revocation::From(b)) => Revocation::From(a.min(b)),
        (Revocation::No, other) | (other, Revocation::No) => other,
    }
}

fn of<'a>(
    created: u64,
    signatures: &(impl Iterator<Item = &'a Signature> + Clone),
    binding: SignatureType,
    revoking: SignatureType,
    now: u64,
) -> Option<Validity> {
    let of_type = |typ| signatures.clone().filter(move |s| s.typ() == Some(typ));
    // DE: Reihenfolge: gültig, dann eigene Laufzeit abgelaufen (`expired` lehnt ab), dann aus der Zukunft (`known`
    //     lehnt ab). Ein abgelaufener Schlüssel fällt nicht auf ältere Angaben zurück (RFC 9580, 5.2.3.10); bei
    //     gleicher Zeit zählt das frühere Ende.
    // EN: Order: valid, then own lifetime over (`expired` refuses), then from the future (`known` refuses). An
    //     expired key does not fall back to older settings (RFC 9580, 5.2.3.10); on equal times the earlier end counts.
    let (newest, _, bound, end) = of_type(binding)
        .filter_map(|s| {
            let bound = secs(s)?;
            let key_end = end(created, s.key_expiration_time());
            let own_end = end(bound, s.signature_expiration_time());
            let rank = match own_end {
                _ if bound > now + SKEW => 0,
                Some(own_end) if now >= own_end => 1,
                _ => 2,
            };
            Some((s, rank, bound, earliest(key_end, own_end)))
        })
        .max_by_key(|(_, rank, bound, end)| (*rank, *bound, Reverse(end.unwrap_or(u64::MAX))))?;
    Some(Validity {
        created,
        bound,
        end,
        revocation: of_type(revoking)
            .map(revocation)
            .fold(Revocation::No, strictest),
        flags: newest.key_flags(),
    })
}

/// DE: Primärschlüssel; bei v6 stehen Ablauf und Flags in der direkten Schlüsselsignatur (RFC 9580, 5.2.3.10).
/// EN: Primary key; for v6 expiry and flags are on the direct key signature (RFC 9580, 5.2.3.10).
pub(super) fn primary(key: &SignedPublicKey, now: u64) -> Option<Validity> {
    of(
        key.primary_key.created_at().as_secs().into(),
        &key.details
            .direct_signatures
            .iter()
            .chain(&key.details.revocation_signatures),
        SignatureType::Key,
        SignatureType::KeyRevocation,
        now,
    )
}

pub(super) fn subkey(sub: &SignedPublicSubKey, now: u64) -> Option<Validity> {
    of(
        sub.key.created_at().as_secs().into(),
        &sub.signatures.iter(),
        SignatureType::SubkeyBinding,
        SignatureType::SubkeyRevocation,
        now,
    )
}

impl Validity {
    /// DE/EN: Jetzt nutzbar (Verschlüsseln, strenge Prüfung) / usable now (encryption, strict check).
    pub(super) fn now(&self, now: u64) -> Result<(), Problem> {
        if self.revocation != Revocation::No {
            return Err(Problem::Revoked);
        }
        self.known(now)?;
        self.expired(now)
    }

    /// DE/EN: Gültig, als die Signatur zum Zeitpunkt `made` entstand / valid when the signature was made at `made`.
    pub(super) fn at(&self, made: u64, now: u64) -> Result<(), Problem> {
        match self.revocation {
            Revocation::Always => return Err(Problem::Revoked),
            Revocation::From(at) if made >= at => return Err(Problem::Revoked),
            Revocation::From(_) | Revocation::No => {}
        }
        self.known(now)?;
        if made + SKEW < self.created {
            return Err(Problem::Early);
        }
        self.expired(made)
    }

    /// DE/EN: Schlüssel und Selbstsignatur nicht aus der Zukunft / key and self-signature not from the future.
    fn known(&self, now: u64) -> Result<(), Problem> {
        if self.created.max(self.bound) > now + SKEW {
            return Err(Problem::Early);
        }
        Ok(())
    }

    fn expired(&self, time: u64) -> Result<(), Problem> {
        if self.end.is_some_and(|end| time >= end) {
            return Err(Problem::Expired);
        }
        Ok(())
    }
}

/// DE/EN: Ergebnis der Zeitprüfung einer Dokumentsignatur / outcome of the time check of a document signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Made {
    At(u64),
    Expired,
    /// DE/EN: Ohne Zeit oder aus der Zukunft / without a time or from the future.
    Implausible,
}

pub(super) fn made(signature: &Signature, now: u64) -> Made {
    let expires = signature.signature_expiration_time();
    match secs(signature) {
        Some(at) if at > now + SKEW => Made::Implausible,
        Some(at) if end(at, expires).is_some_and(|end| now >= end) => Made::Expired,
        Some(at) => Made::At(at),
        None => Made::Implausible,
    }
}
