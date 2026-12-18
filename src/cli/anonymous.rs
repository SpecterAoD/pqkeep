//! DE: Anonyme Empfänger (experimentell, #316/#340) auf der Kommandozeile und in der Stufe
//! „Privatsphäre hoch“: `--anonymous-recipients` verlangt ML-KEM-1024 (sonst Bedienfehler); die
//! Stufe nimmt sie mit, wenn alle Empfänger ML-KEM-1024 sind (sonst Hinweis und sichtbare IDs).
//! Jede Nutzung warnt „experimentell“; abwählbar mit `--no-anonymous-recipients`.
//! EN: Anonymous recipients (experimental, #316/#340) on the command line and in the level "privacy
//! high": `--anonymous-recipients` requires ML-KEM-1024 (else a usage error); the level includes
//! them when all recipients are ML-KEM-1024 (else a notice and visible IDs). Every use warns
//! "experimental"; can be deselected with `--no-anonymous-recipients`.

use clap::{Arg, ArgMatches};
use pqkeep::crypto::{KemAlgorithm, KeyAlgorithm};
use pqkeep::envelope::PublicKeyFile;
use pqkeep::files::EncryptOptions;
use pqkeep::security::Lang;

use super::io::{CliResult, Failure, code, localize};

/// DE: Name des Abwahl-Schalters. EN: Name of the deselect switch.
pub const NO_ANONYMOUS: &str = "no-anonymous-recipients";

/// DE: Argument für `encrypt`. EN: Argument for `encrypt`.
pub fn no_arg(lang: Lang) -> Arg {
    let help = match lang {
        Lang::De => {
            "Anonyme Empfänger (experimentell) aus der Stufe --privacy high abwählen – Empfänger-IDs bleiben sichtbar"
        }
        Lang::En => {
            "Deselect anonymous recipients (experimental) from the level --privacy high – recipient IDs stay visible"
        }
    };
    super::args::flag(NO_ANONYMOUS, help).conflicts_with(super::recipients::ANONYMOUS)
}

fn flag(m: &ArgMatches, name: &str) -> bool {
    m.try_get_one::<bool>(name).ok().flatten() == Some(&true)
}

fn all_1024(keys: &[PublicKeyFile]) -> bool {
    keys.iter()
        .all(|k| k.algorithm() == KeyAlgorithm::Kem(KemAlgorithm::MlKem1024))
}

fn note(text: &str, lang: Lang) {
    eprintln!("{}", localize(text, lang));
}

/// DE: Optionen samt Entscheidung über anonyme Empfänger (nach dem Laden der Empfänger).
/// EN: Options including the decision on anonymous recipients (after loading the recipients).
pub fn options(m: &ArgMatches, keys: &[PublicKeyFile], lang: Lang) -> CliResult<EncryptOptions> {
    let explicit = super::recipients::anonymous(m);
    let level = super::privacy::high(m) && !flag(m, NO_ANONYMOUS) && !keys.is_empty();
    let base = super::privacy::options(m);
    if !explicit && !level {
        return Ok(EncryptOptions {
            anonymous: false,
            ..base
        });
    }
    if !all_1024(keys) {
        if explicit {
            let text = super::recipients::message("anonymous_kem").unwrap_or_default();
            return Err(Failure::new(code::USAGE, localize(text, lang)));
        }
        note(
            "Hinweis: anonyme Empfänger übersprungen – nicht alle Empfänger haben ML-KEM-1024; die Empfänger-IDs bleiben sichtbar. / Note: anonymous recipients skipped – not all recipients use ML-KEM-1024; recipient IDs stay visible.",
            lang,
        );
        return Ok(EncryptOptions {
            anonymous: false,
            ..base
        });
    }
    note(
        "Warnung: anonyme Empfänger sind EXPERIMENTELL – die Anonymität von ML-KEM (FIPS 203) ist noch nicht formal belegt (#340). / Warning: anonymous recipients are EXPERIMENTAL – the anonymity of ML-KEM (FIPS 203) is not yet formally established (#340).",
        lang,
    );
    if !explicit {
        note(
            "Abwählen mit --no-anonymous-recipients. / Deselect with --no-anonymous-recipients.",
            lang,
        );
    }
    Ok(EncryptOptions {
        anonymous: true,
        ..base
    })
}
