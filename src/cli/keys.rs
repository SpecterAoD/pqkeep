//! Creating and inspecting key containers.

use std::path::PathBuf;

use clap::ArgMatches;
use pqkeep::crypto::KeyAlgorithm;
use pqkeep::crypto::kdf::KdfProfile;
use pqkeep::envelope::{self, KeyFile, Metadata, Overwrite};
use pqkeep::security::Lang;

use super::io::{CliResult, Failure, allow_overwrite, code, fingerprint, read_passphrase};
use super::text::Texts;
use super::validate::print_rejection;

fn s(m: &ArgMatches, id: &str) -> Option<String> {
    m.get_one::<String>(id).cloned()
}

fn target(t: &Texts, lang: Lang, m: &ArgMatches) -> CliResult<(PathBuf, Overwrite)> {
    let out = m.get_one::<PathBuf>("out").cloned().unwrap_or_default();
    let replace = allow_overwrite(t, lang, &out, m.get_flag("force"), m.get_flag("yes"))?;
    Ok((
        out,
        if replace {
            Overwrite::Yes
        } else {
            Overwrite::No
        },
    ))
}

/// DE: Neuen bzw. übernommenen Schlüssel (`seed`) schützen und speichern; gibt den Schlüssel zurück.
/// EN: Protect and save a new or imported key (`seed`); returns the key.
pub(super) fn protect_new(
    t: &Texts,
    lang: Lang,
    m: &ArgMatches,
    alg: KeyAlgorithm,
    seed: Option<pqkeep::crypto::SecretBytes>,
) -> CliResult<KeyFile> {
    // DE: --name und --out sind Pflicht. EN: --name and --out are required.
    if s(m, "name").is_none() || m.get_one::<PathBuf>("out").is_none() {
        return Err(Failure::new(code::USAGE, t.msg_need_name_out));
    }
    let meta = Metadata {
        name: s(m, "name").unwrap_or_default(),
        organization: s(m, "organization"),
        company: s(m, "company"),
        department: s(m, "department"),
        account_type: s(m, "account-type"),
    };
    let profile = if s(m, "profile").as_deref() == Some("hardened") {
        KdfProfile::Hardened
    } else {
        KdfProfile::Standard
    };
    let (out, overwrite) = target(t, lang, m)?;
    let fail = |e: pqkeep::Error| Failure::from_error(&e, lang);
    meta.normalized().map_err(fail)?;
    let pass = read_passphrase(t, lang, m.get_flag("passphrase-stdin"), true)?;
    let strong = match super::validate::strong(m, pass) {
        Ok(p) => p,
        Err(rejection) => {
            print_rejection(t, lang, &rejection);
            return Err(Failure::new(code::WEAK, ""));
        }
    };
    let params = profile.params();
    let key = match &seed {
        None => KeyFile::generate(&strong, alg, &meta, &params),
        Some(seed) => {
            let seed = seed.expose();
            pqkeep::crypto::age_key::public_from_seed(seed)
                .and_then(|public| KeyFile::create(&strong, alg, seed, &public, &meta, &params))
        }
    }
    .map_err(fail)?;
    drop((strong, seed));
    envelope::save(&key, &out, overwrite).map_err(fail)?;
    println!("{}: {}", t.msg_created, out.display());
    println!("{}: {}", t.lbl_algorithm, alg.id());
    println!("{}: {}", t.msg_fingerprint, fingerprint(&key.key_id_hex()));
    eprintln!("{}", t.msg_metadata_plaintext);
    Ok(key)
}

fn print_meta(t: &Texts, meta: &Metadata) {
    println!("{}: {}", t.lbl_name, meta.name);
    let optional = [
        (t.lbl_organization, &meta.organization),
        (t.lbl_company, &meta.company),
        (t.lbl_department, &meta.department),
        (t.lbl_account_type, &meta.account_type),
    ];
    for (label, value) in optional {
        if let Some(v) = value {
            println!("{label}: {v}");
        }
    }
}

/// DE: `pqkeep inspect`. EN: `pqkeep inspect`.
pub fn inspect(t: &Texts, lang: Lang, m: &ArgMatches) -> CliResult {
    let fail = |e: pqkeep::Error| Failure::from_error(&e, lang);
    let file = m.get_one::<PathBuf>("file").cloned().unwrap_or_default();
    let (key, warnings) = envelope::load(&file, &pqkeep::KEY_ALGORITHMS).map_err(fail)?;
    let k = key.kdf_params();
    println!("{}: {}", t.lbl_type, t.type_key);
    println!("{}: {}", t.lbl_algorithm, key.algorithm().id());
    println!("{}: {}", t.lbl_key_id, fingerprint(&key.key_id_hex()));
    println!("{}: {}", t.lbl_created, key.created_utc());
    print_meta(t, key.metadata());
    println!(
        "{}: m={} KiB, t={}, p={}",
        t.lbl_kdf, k.memory_kib, k.iterations, k.parallelism
    );
    for w in warnings {
        eprintln!("{}: {}", t.msg_warning, w.message(lang));
    }
    Ok(())
}
