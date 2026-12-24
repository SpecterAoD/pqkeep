//! DE: Ablauf und Widerruf von `OpenPGP`-Zertifikaten (#499). Zertifikate, Selbstsignaturen und Widerrufe mit
//! beliebigen Zeitpunkten baut rPGP zur Laufzeit.
//! EN: Expiry and revocation of `OpenPGP` certificates (#499). rPGP builds certificates, self-signatures and
//! revocations with arbitrary times at runtime.
#![allow(clippy::unwrap_used)]

#[path = "../../pqkeep-container/tests/common/allocator.rs"]
mod allocator;

use std::fs;
use std::num::NonZero;
use std::path::PathBuf;

use pgp::composed::{ArmorOptions, DetachedSignature, SignedPublicKey, SignedSecretKey};
use pgp::packet::{RevocationCode, SignatureType, SubpacketData};
use pgp::types::{ExpirationDuration, Password, Timestamp};
use pqkeep_container::Error;

mod pgp_fixture;
use pgp_fixture::{
    DAY, ago, config, direct, key, lasting, on_subkey, reason, revoked, with_direct,
};

const DATA: &[u8] = b"signed or encrypted\n";
const EXPIRED: Error = Error::InvalidInput {
    field: "certificate_expired",
};
const REVOKED: Error = Error::InvalidInput {
    field: "certificate_revoked",
};
const SIGNER_EXPIRED: Error = Error::InvalidInput {
    field: "signer_expired",
};
const SIGNER_REVOKED: Error = Error::InvalidInput {
    field: "signer_revoked",
};

struct Files {
    dir: tempfile::TempDir,
    cert: PathBuf,
}

fn files_for(public: &SignedPublicKey) -> Files {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("data"), DATA).unwrap();
    let cert = dir.path().join("cert.asc");
    let armored = public.to_armored_string(ArmorOptions::default()).unwrap();
    fs::write(&cert, armored).unwrap();
    Files { dir, cert }
}

/// DE/EN: Verschlüsseln; bei Fehler darf keine Datei entstehen / encrypt; an error must leave no file.
fn encrypt(public: &SignedPublicKey) -> pqkeep_container::Result<()> {
    let f = files_for(public);
    let out = f.dir.path().join("out.pgp");
    let result = pqkeep_openpgp::pgp_encrypt_file(&f.dir.path().join("data"), &out, &[&f.cert]);
    assert_eq!(out.exists(), result.is_ok());
    result
}

/// DE: Signatur zum Zeitpunkt `at`: (Standard, streng). EN: Signature made at `at`: (default, strict).
fn verify(
    key: &SignedSecretKey,
    public: &SignedPublicKey,
    subkey: Option<usize>,
    at: u32,
    extra: Vec<SubpacketData>,
) -> (Option<Error>, Option<Error>) {
    let f = files_for(public);
    let signature = match subkey {
        Some(index) => {
            let signer = &key.secret_subkeys[index].key;
            config(signer, SignatureType::Binary, at, extra).sign(signer, &Password::empty(), DATA)
        }
        None => config(&key.primary_key, SignatureType::Binary, at, extra).sign(
            &key.primary_key,
            &Password::empty(),
            DATA,
        ),
    };
    let armored = DetachedSignature::new(signature.unwrap())
        .to_armored_string(ArmorOptions::default())
        .unwrap();
    let (data, sig) = (f.dir.path().join("data"), f.dir.path().join("data.asc"));
    fs::write(&sig, armored).unwrap();
    (
        pqkeep_openpgp::pgp_verify_file(&data, &sig, &f.cert).err(),
        pqkeep_openpgp::pgp_verify_file_strict(&data, &sig, &f.cert).err(),
    )
}

#[test]
fn a_valid_certificate_encrypts_and_verifies_under_both_rules() {
    let key = key();
    let public = with_direct(&key, vec![direct(&key, ago(100), vec![lasting(200)])]);
    assert_eq!(encrypt(&public), Ok(()));
    assert_eq!(verify(&key, &public, None, ago(50), vec![]), (None, None));
    assert_eq!(
        verify(&key, &public, Some(0), ago(50), vec![]),
        (None, None)
    );
}

#[test]
fn an_expired_certificate_only_keeps_signatures_from_its_lifetime() {
    let key = key();
    let public = with_direct(&key, vec![direct(&key, ago(100), vec![lasting(60)])]);
    assert_eq!(encrypt(&public), Err(EXPIRED));
    for signer in [None, Some(0)] {
        assert_eq!(
            verify(&key, &public, signer, ago(50), vec![]),
            (None, Some(SIGNER_EXPIRED)),
            "made before expiry by {signer:?}"
        );
        assert_eq!(
            verify(&key, &public, signer, ago(30), vec![]),
            (Some(SIGNER_EXPIRED), Some(SIGNER_EXPIRED)),
            "made after expiry by {signer:?}"
        );
    }
}

/// DE: Die neueste Selbstsignatur zählt, unabhängig von der Reihenfolge in der Datei.
/// EN: The newest self-signature counts, whatever the order in the file.
#[test]
fn the_newest_self_signature_decides_in_any_order() {
    let key = key();
    let old = |days| direct(&key, ago(100), vec![lasting(days)]);
    let new = |days| direct(&key, ago(80), vec![lasting(days)]);
    for flip in [false, true] {
        let mut shortened = vec![old(200), new(60)];
        let mut extended = vec![old(60), new(200)];
        if flip {
            shortened.reverse();
            extended.reverse();
        }
        assert_eq!(encrypt(&with_direct(&key, shortened)), Err(EXPIRED));
        assert_eq!(encrypt(&with_direct(&key, extended)), Ok(()));
    }
}

/// DE: Eine Selbstsignatur aus der Zukunft (Uhr des Ausstellers geht vor) verdeckt die gültige ältere nicht.
/// EN: A self-signature from the future (issuer's clock ahead) does not hide the valid older one.
#[test]
fn a_future_self_signature_does_not_hide_a_valid_older_one() {
    let key = key();
    let tomorrow = Timestamp::now().as_secs() + DAY;
    let early = |extra| direct(&key, tomorrow, extra);
    let old = |days| direct(&key, ago(100), vec![lasting(days)]);
    for flip in [false, true] {
        let mut usable = vec![old(200), early(vec![lasting(1)])];
        let mut expired = vec![old(60), early(vec![])];
        if flip {
            usable.reverse();
            expired.reverse();
        }
        let public = with_direct(&key, usable);
        assert_eq!(encrypt(&public), Ok(()));
        assert_eq!(verify(&key, &public, None, ago(50), vec![]), (None, None));
        assert_eq!(encrypt(&with_direct(&key, expired)), Err(EXPIRED));
    }
    // DE/EN: Unterschlüssel ebenso / subkeys likewise.
    let mut public = with_direct(&key, vec![old(200)]);
    for index in [0, 1] {
        public.public_subkeys[index].signatures = [ago(100), tomorrow]
            .map(|at| on_subkey(&key, index, SignatureType::SubkeyBinding, at, vec![]))
            .to_vec();
    }
    assert_eq!(encrypt(&public), Ok(()));
    assert_eq!(
        verify(&key, &public, Some(0), ago(50), vec![]),
        (None, None)
    );
    // DE/EN: Nur aus der Zukunft: weiter abgelehnt / only from the future: still refused.
    let public = with_direct(&key, vec![early(vec![])]);
    assert!(encrypt(&public).is_err());
    assert!(verify(&key, &public, None, ago(50), vec![]).0.is_some());
}

/// DE: Eine Selbstsignatur mit abgelaufener eigener Laufzeit verdeckt die gültige ältere nicht; ein abgelaufener
/// Schlüssel fällt dagegen nicht auf ältere Angaben zurück (RFC 9580, 5.2.3.10).
/// EN: A self-signature whose own lifetime has elapsed does not hide the valid older one; an expired key, however,
/// does not fall back to older settings (RFC 9580, 5.2.3.10).
#[test]
fn a_lapsed_self_signature_does_not_hide_a_valid_older_one() {
    let key = key();
    let lapsed = |days: u32| {
        let life = ExpirationDuration::from_secs(NonZero::new(days * DAY).unwrap());
        vec![SubpacketData::SignatureExpirationTime(life)]
    };
    let old = |extra| direct(&key, ago(100), extra);
    for flip in [false, true] {
        let mut usable = vec![old(vec![]), direct(&key, ago(80), lapsed(20))];
        let mut expired = vec![old(vec![lasting(60)]), direct(&key, ago(80), lapsed(20))];
        if flip {
            usable.reverse();
            expired.reverse();
        }
        let public = with_direct(&key, usable);
        assert_eq!(encrypt(&public), Ok(()));
        assert_eq!(verify(&key, &public, None, ago(50), vec![]), (None, None));
        assert_eq!(encrypt(&with_direct(&key, expired)), Err(EXPIRED));
    }
    // DE/EN: Unterschlüssel ebenso / subkeys likewise.
    let mut public = with_direct(&key, vec![old(vec![])]);
    for index in [0, 1] {
        public.public_subkeys[index].signatures = [(ago(100), vec![]), (ago(80), lapsed(20))]
            .map(|(at, extra)| on_subkey(&key, index, SignatureType::SubkeyBinding, at, extra))
            .to_vec();
    }
    assert_eq!(encrypt(&public), Ok(()));
    assert_eq!(
        verify(&key, &public, Some(0), ago(50), vec![]),
        (None, None)
    );
    // DE/EN: Nur abgelaufene, auch neben einer aus der Zukunft / only lapsed ones, also beside a future one.
    let tomorrow = Timestamp::now().as_secs() + DAY;
    for extra in [vec![], vec![direct(&key, tomorrow, vec![])]] {
        let public = with_direct(&key, [vec![old(lapsed(60))], extra].concat());
        assert_eq!(encrypt(&public), Err(EXPIRED));
        assert_eq!(
            verify(&key, &public, None, ago(50), vec![]),
            (None, Some(SIGNER_EXPIRED))
        );
    }
}

#[test]
fn a_compromised_or_unexplained_revocation_ends_every_signature() {
    let key = key();
    for code in [
        None,
        Some(RevocationCode::NoReason),
        Some(RevocationCode::KeyCompromised),
        Some(RevocationCode::Private100),
    ] {
        let public = revoked(&key, ago(10), code);
        assert_eq!(encrypt(&public), Err(REVOKED), "{code:?}");
        for signer in [None, Some(0)] {
            assert_eq!(
                verify(&key, &public, signer, ago(50), vec![]),
                (Some(SIGNER_REVOKED), Some(SIGNER_REVOKED)),
                "{code:?} {signer:?}"
            );
        }
    }
}

#[test]
fn a_superseded_or_retired_certificate_keeps_older_signatures() {
    let key = key();
    for code in [RevocationCode::KeySuperseded, RevocationCode::KeyRetired] {
        let public = revoked(&key, ago(10), Some(code));
        assert_eq!(encrypt(&public), Err(REVOKED), "{code:?}");
        assert_eq!(
            verify(&key, &public, None, ago(50), vec![]),
            (None, Some(SIGNER_REVOKED)),
            "before {code:?}"
        );
        assert_eq!(
            verify(&key, &public, None, ago(5), vec![]),
            (Some(SIGNER_REVOKED), Some(SIGNER_REVOKED)),
            "after {code:?}"
        );
    }
}

#[test]
fn subkeys_follow_the_same_rules() {
    let key = key();
    let bind = |index, extra| {
        let mut public = with_direct(&key, vec![direct(&key, ago(100), vec![])]);
        let binding = on_subkey(&key, index, SignatureType::SubkeyBinding, ago(100), extra);
        public.public_subkeys[index].signatures = vec![binding];
        public
    };
    assert_eq!(encrypt(&bind(1, vec![])), Ok(()));
    assert_eq!(encrypt(&bind(1, vec![lasting(60)])), Err(EXPIRED));
    let public = bind(0, vec![lasting(60)]);
    assert_eq!(
        verify(&key, &public, Some(0), ago(50), vec![]),
        (None, Some(SIGNER_EXPIRED))
    );
    assert_eq!(
        verify(&key, &public, Some(0), ago(30), vec![]).0,
        Some(SIGNER_EXPIRED)
    );
    for (code, older) in [
        (RevocationCode::KeyRetired, None),
        (RevocationCode::KeyCompromised, Some(SIGNER_REVOKED)),
    ] {
        let mut public = bind(0, vec![]);
        public.public_subkeys[0].signatures.push(on_subkey(
            &key,
            0,
            SignatureType::SubkeyRevocation,
            ago(10),
            reason(Some(code)),
        ));
        assert_eq!(
            verify(&key, &public, Some(0), ago(50), vec![]),
            (older, Some(SIGNER_REVOKED))
        );
    }
}

/// DE: Die Signatur selbst: abgelaufen, aus der Zukunft oder älter als der Schlüssel.
/// EN: The signature itself: expired, from the future, or older than the key.
#[test]
fn expired_future_or_too_old_signatures_are_refused() {
    let key = key();
    let public = with_direct(&key, vec![direct(&key, ago(100), vec![])]);
    let refused = |field| {
        let error = Some(Error::InvalidInput { field });
        (error.clone(), error)
    };
    let expiry = ExpirationDuration::from_secs(NonZero::new(DAY).unwrap());
    let expiry = vec![SubpacketData::SignatureExpirationTime(expiry)];
    assert_eq!(
        verify(&key, &public, None, ago(50), expiry),
        refused("signature_expired")
    );
    let tomorrow = Timestamp::now().as_secs() + DAY;
    for at in [tomorrow, ago(150)] {
        assert_eq!(
            verify(&key, &public, None, at, vec![]),
            refused("signature_time")
        );
    }
}
