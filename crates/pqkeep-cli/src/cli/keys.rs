//! Creating and inspecting key containers.

use std::path::PathBuf;

use clap::ArgMatches;
use pqkeep::crypto::KeyAlgorithm;
use pqkeep::crypto::kdf::KdfProfile;
use pqkeep::envelope::{self, KeyFile, Metadata, Overwrite};

use super::io::{CliResult, Failure, allow_overwrite, code, fingerprint, read_passphrase};
use super::output::visible;
use super::text;

fn s(m: &ArgMatches, id: &str) -> Option<String> {
    m.get_one::<String>(id).cloned()
}

fn target(m: &ArgMatches) -> CliResult<(PathBuf, Overwrite)> {
    let out = m.get_one::<PathBuf>("out").cloned().unwrap_or_default();
    let replace = allow_overwrite(&out, m.get_flag("force"), m.get_flag("yes"))?;
    Ok((
        out,
        if replace {
            Overwrite::Yes
        } else {
            Overwrite::No
        },
    ))
}

/// Protect and save a new or imported key (`seed`); returns the key.
pub(super) fn protect_new(
    m: &ArgMatches,
    alg: KeyAlgorithm,
    seed: Option<pqkeep::crypto::SecretBytes>,
) -> CliResult<KeyFile> {
    // --name and --out are required.
    if s(m, "name").is_none() || m.get_one::<PathBuf>("out").is_none() {
        return Err(Failure::new(code::USAGE, text::MSG_NEED_NAME_OUT));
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
    let (out, overwrite) = target(m)?;
    let fail = |e: pqkeep::Error| Failure::from_error(&e);
    meta.normalized().map_err(fail)?;
    let pass = read_passphrase(m.get_flag("passphrase-stdin"), true)?;
    let strong = super::validate::strong(m, pass)?;
    let params = profile.params();
    let key = match &seed {
        None => KeyFile::generate(&strong, alg, &meta, &params),
        Some(seed) => {
            let seed = seed.expose();
            pqkeep::age::age_key::public_from_seed(seed)
                .and_then(|public| KeyFile::create(&strong, alg, seed, &public, &meta, &params))
        }
    }
    .map_err(fail)?;
    drop((strong, seed));
    envelope::save(&key, &out, overwrite).map_err(fail)?;
    out!("{}: {}", text::MSG_CREATED, visible(&out.to_string_lossy()))?;
    out!("{}: {}", text::LBL_ALGORITHM, alg.id())?;
    out!(
        "{}: {}",
        text::MSG_FINGERPRINT,
        fingerprint(&key.key_id_hex())
    )?;
    note!("{}", text::MSG_METADATA_PLAINTEXT);
    Ok(key)
}

fn print_meta(meta: &Metadata) -> CliResult {
    out!("{}: {}", text::LBL_NAME, visible(&meta.name))?;
    let optional = [
        (text::LBL_ORGANIZATION, &meta.organization),
        (text::LBL_COMPANY, &meta.company),
        (text::LBL_DEPARTMENT, &meta.department),
        (text::LBL_ACCOUNT_TYPE, &meta.account_type),
    ];
    for (label, value) in optional {
        if let Some(v) = value {
            out!("{label}: {}", visible(v))?;
        }
    }
    Ok(())
}

/// `pqkeep inspect`.
pub fn inspect(m: &ArgMatches) -> CliResult {
    let fail = |e: pqkeep::Error| Failure::from_error(&e);
    let file = m.get_one::<PathBuf>("file").cloned().unwrap_or_default();
    let (key, warnings) = envelope::load(&file, &pqkeep::KEY_ALGORITHMS).map_err(fail)?;
    let k = key.kdf_params();
    out!("{}: {}", text::LBL_TYPE, text::TYPE_KEY)?;
    out!("{}: {}", text::LBL_ALGORITHM, key.algorithm().id())?;
    out!("{}: {}", text::LBL_KEY_ID, fingerprint(&key.key_id_hex()))?;
    out!("{}: {}", text::LBL_CREATED, key.created_utc())?;
    print_meta(key.metadata())?;
    out!(
        "{}: m={} KiB, t={}, p={}",
        text::LBL_KDF,
        k.memory_kib,
        k.iterations,
        k.parallelism
    )?;
    for w in warnings {
        note!("{}: {}", text::MSG_WARNING, super::io::file_warning(w));
    }
    Ok(())
}
