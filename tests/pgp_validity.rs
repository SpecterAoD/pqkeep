//! DE: Ablauf und Widerruf von `OpenPGP`-Zertifikaten (#499). Zertifikate, Selbstsignaturen und Widerrufe mit
//! beliebigen Zeitpunkten baut rPGP zur Laufzeit.
//! EN: Expiry and revocation of `OpenPGP` certificates (#499). rPGP builds certificates, self-signatures and
//! revocations with arbitrary times at runtime.
#![allow(clippy::unwrap_used)]

use std::fs;
use std::num::NonZero;
use std::path::PathBuf;

use pgp::composed::{
    ArmorOptions, DetachedSignature, EncryptionCaps, KeyType, SecretKeyParamsBuilder,
    SignedPublicKey, SignedSecretKey, SubkeyParamsBuilder,
};
use pgp::packet::{
    KeyFlags, RevocationCode, Signature, SignatureConfig, SignatureType, Subpacket, SubpacketData,
};
use pgp::types::{ExpirationDuration, KeyVersion, Password, Timestamp};
use pqkeep::{Error, files};

const DATA: &[u8] = b"signed or encrypted\n";
const DAY: u32 = 86_400;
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

fn rng() -> rand::rand_core::UnwrapErr<rand::rngs::SysRng> {
    rand::rand_core::UnwrapErr(rand::rngs::SysRng)
}

/// DE/EN: Zeitpunkt vor `days` Tagen / the time `days` days ago.
fn ago(days: u32) -> u32 {
    Timestamp::now().as_secs() - days * DAY
}

/// DE: 100 Tage alter Schlüssel: Primärschlüssel und Unterschlüssel 0 signieren, Unterschlüssel 1 verschlüsselt.
/// EN: 100-day-old key: primary and subkey 0 sign, subkey 1 encrypts.
fn key() -> SignedSecretKey {
    let created = Timestamp::from_secs(ago(100));
    let sub = |key_type, sign, encrypt| {
        SubkeyParamsBuilder::default()
            .version(KeyVersion::V6)
            .key_type(key_type)
            .created_at(created)
            .can_sign(sign)
            .can_encrypt(encrypt)
            .build()
            .unwrap()
    };
    SecretKeyParamsBuilder::default()
        .version(KeyVersion::V6)
        .key_type(KeyType::MlDsa65Ed25519)
        .created_at(created)
        .can_certify(true)
        .can_sign(true)
        .primary_user_id("V <v@example.org>".into())
        .subkeys(vec![
            sub(KeyType::MlDsa65Ed25519, true, EncryptionCaps::None),
            sub(KeyType::MlKem768X25519, false, EncryptionCaps::All),
        ])
        .build()
        .unwrap()
        .generate(&mut rng())
        .unwrap()
}

fn lasting(days: u32) -> SubpacketData {
    SubpacketData::KeyExpirationTime(ExpirationDuration::from_secs(
        NonZero::new(days * DAY).unwrap(),
    ))
}

fn config(
    signer: &impl pgp::types::SigningKey,
    typ: SignatureType,
    at: u32,
    extra: Vec<SubpacketData>,
) -> SignatureConfig {
    let mut config = SignatureConfig::from_key(&mut rng(), signer, typ).unwrap();
    let base = [
        SubpacketData::SignatureCreationTime(Timestamp::from_secs(at)),
        SubpacketData::IssuerFingerprint(signer.fingerprint()),
    ];
    config.hashed_subpackets = base
        .into_iter()
        .chain(extra)
        .map(|data| Subpacket::regular(data).unwrap())
        .collect();
    config
}

/// DE/EN: Selbstsignatur des Primärschlüssels / self-signature of the primary key.
fn direct(key: &SignedSecretKey, at: u32, mut extra: Vec<SubpacketData>) -> Signature {
    let mut flags = KeyFlags::default();
    flags.set_certify(true);
    flags.set_sign(true);
    extra.push(SubpacketData::KeyFlags(flags));
    let primary = &key.primary_key;
    config(primary, SignatureType::Key, at, extra)
        .sign_key(primary, &Password::empty(), primary.public_key())
        .unwrap()
}

fn reason(code: Option<RevocationCode>) -> Vec<SubpacketData> {
    code.map(|code| SubpacketData::RevocationReason(code, Vec::new().into()))
        .into_iter()
        .collect()
}

fn revoked(key: &SignedSecretKey, at: u32, code: Option<RevocationCode>) -> SignedPublicKey {
    let primary = &key.primary_key;
    let revocation = config(primary, SignatureType::KeyRevocation, at, reason(code))
        .sign_key(primary, &Password::empty(), primary.public_key())
        .unwrap();
    let mut public = key.to_public_key();
    public.details.direct_signatures = vec![direct(key, ago(100), vec![])];
    public.details.revocation_signatures.push(revocation);
    public
}

/// DE/EN: Bindung bzw. Widerruf eines Unterschlüssels / binding or revocation of a subkey.
fn on_subkey(
    key: &SignedSecretKey,
    index: usize,
    typ: SignatureType,
    at: u32,
    mut extra: Vec<SubpacketData>,
) -> Signature {
    let (primary, subkey) = (&key.primary_key, &key.secret_subkeys[index].key);
    if typ == SignatureType::SubkeyBinding {
        let mut flags = KeyFlags::default();
        flags.set_sign(index == 0);
        flags.set_encrypt_storage(index == 1);
        extra.push(SubpacketData::KeyFlags(flags));
        if index == 0 {
            let back = config(subkey, SignatureType::KeyBinding, at, vec![])
                .sign_primary_key_binding(
                    subkey,
                    subkey.public_key(),
                    &Password::empty(),
                    primary.public_key(),
                )
                .unwrap();
            extra.push(SubpacketData::EmbeddedSignature(Box::new(back)));
        }
    }
    config(primary, typ, at, extra)
        .sign_subkey_binding(
            primary,
            primary.public_key(),
            &Password::empty(),
            subkey.public_key(),
        )
        .unwrap()
}

/// DE/EN: Zertifikat mit genau diesen Selbstsignaturen / certificate with exactly these self-signatures.
fn with_direct(key: &SignedSecretKey, signatures: Vec<Signature>) -> SignedPublicKey {
    let mut public = key.to_public_key();
    public.details.direct_signatures = signatures;
    public
}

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
fn encrypt(public: &SignedPublicKey) -> pqkeep::Result<()> {
    let f = files_for(public);
    let out = f.dir.path().join("out.pgp");
    let result = files::pgp_encrypt_file(&f.dir.path().join("data"), &out, &[&f.cert]);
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
        files::pgp_verify_file(&data, &sig, &f.cert).err(),
        files::pgp_verify_file_strict(&data, &sig, &f.cert).err(),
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
