//! DE: Befehle rund um Schlüssel: generate, export, inspect.
//! EN: Key-related commands: generate, export, inspect.

use std::path::{Path, PathBuf};

use clap::ArgMatches;
use pqkeep::crypto::kdf::KdfProfile;
use pqkeep::crypto::{DsaAlgorithm, KemAlgorithm, KeyAlgorithm};
use pqkeep::envelope::{self, KeyFile, Metadata, Overwrite, PUBLIC_MAGIC};
use pqkeep::files::{self, Content, HeaderMode};
use pqkeep::security::Lang;

use super::io::{CliResult, Failure, allow_overwrite, code, fingerprint, read_passphrase};
use super::text::Texts;
use super::validate::print_rejection;

fn algorithm(name: &str) -> KeyAlgorithm {
    match name {
        "ml-kem-512" => KeyAlgorithm::Kem(KemAlgorithm::MlKem512),
        "ml-kem-1024" => KeyAlgorithm::Kem(KemAlgorithm::MlKem1024),
        "ml-dsa-44" => KeyAlgorithm::Dsa(DsaAlgorithm::MlDsa44),
        "ml-dsa-65" => KeyAlgorithm::Dsa(DsaAlgorithm::MlDsa65),
        "ml-dsa-87" => KeyAlgorithm::Dsa(DsaAlgorithm::MlDsa87),
        "aes-256" => KeyAlgorithm::Aes256,
        _ => KeyAlgorithm::Kem(KemAlgorithm::MlKem768),
    }
}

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

/// DE: `pqkeep generate`. EN: `pqkeep generate`.
pub fn generate(t: &Texts, lang: Lang, m: &ArgMatches) -> CliResult {
    let alg = algorithm(&s(m, "algorithm").unwrap_or_default());
    protect_new(t, lang, m, alg, None).map(|_| ())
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
    let factor = super::factor_cmd::load(m, lang)?;
    let pass = read_passphrase(t, lang, m.get_flag("passphrase-stdin"), true)?;
    let strong = match super::validate::strong(m, pass) {
        Ok(p) => p,
        Err(rejection) => {
            print_rejection(t, lang, &rejection);
            return Err(Failure::new(code::WEAK, ""));
        }
    };
    // DE: Mit Faktordatei entsteht Version 2, sonst Version 1. EN: Version 2 with a factor file.
    let params = profile.params();
    let key = match (&factor, &seed) {
        (Some(f), None) => KeyFile::generate_with_factor(&strong, f, alg, &meta, &params),
        (None, None) => KeyFile::generate(&strong, alg, &meta, &params),
        (f, Some(seed)) => imported(&strong, f.as_ref(), alg, seed.expose(), &meta, &params),
    }
    .map_err(fail)?;
    drop((strong, factor, seed));
    envelope::save(&key, &out, overwrite).map_err(fail)?;
    println!("{}: {}", t.msg_created, out.display());
    println!("{}: {}", t.lbl_algorithm, alg.id());
    println!("{}: {}", t.msg_fingerprint, fingerprint(&key.key_id_hex()));
    if key.needs_factor() {
        println!("{}", super::factor_cmd::needed(lang));
    }
    eprintln!("{}", t.msg_metadata_plaintext);
    Ok(key)
}

fn imported(
    pass: &pqkeep::security::StrongPassphrase,
    factor: Option<&pqkeep::crypto::factor::Factor>,
    alg: KeyAlgorithm,
    seed: &[u8],
    meta: &Metadata,
    params: &pqkeep::crypto::kdf::KdfParams,
) -> pqkeep::Result<KeyFile> {
    let public = pqkeep::crypto::age_key::public_from_seed(seed)?;
    match factor {
        Some(f) => KeyFile::create_with_factor(pass, f, alg, seed, &public, meta, params),
        None => KeyFile::create(pass, alg, seed, &public, meta, params),
    }
}

/// DE: `pqkeep export`. EN: `pqkeep export`.
pub fn export(t: &Texts, lang: Lang, m: &ArgMatches) -> CliResult {
    let fail = |e: pqkeep::Error| Failure::from_error(&e, lang);
    let file = m.get_one::<PathBuf>("file").cloned().unwrap_or_default();
    let (key, _warnings) = envelope::load(&file).map_err(fail)?;
    let public = key.public_part().map_err(fail)?;
    let (out, overwrite) = target(t, lang, m)?;
    envelope::save_public(&public, &out, overwrite).map_err(fail)?;
    println!("{}: {}", t.msg_exported, out.display());
    println!(
        "{}: {}",
        t.msg_fingerprint,
        fingerprint(&public.key_id_hex())
    );
    eprintln!("{}", t.msg_verify_fingerprint);
    Ok(())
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
    if is_encrypted_file(&file) {
        return inspect_encrypted(t, lang, &file);
    }
    let text = envelope::read_limited(&file).map_err(fail)?;
    if text.contains(PUBLIC_MAGIC) {
        let key = envelope::PublicKeyFile::from_json(&text).map_err(fail)?;
        println!("{}: {}", t.lbl_type, t.type_public);
        println!("{}: {}", t.lbl_algorithm, key.algorithm().id());
        println!("{}: {}", t.lbl_key_id, fingerprint(&key.key_id_hex()));
        println!("{}: {}", t.lbl_created, key.created_utc());
        print_meta(t, key.metadata());
        return Ok(());
    }
    let (key, warnings) = envelope::load(&file).map_err(fail)?;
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
    if key.needs_factor() {
        println!("{}", super::factor_cmd::needed(lang));
    }
    for w in warnings {
        eprintln!("{}: {}", t.msg_warning, w.message(lang));
    }
    Ok(())
}

pub(super) fn is_encrypted_file(path: &Path) -> bool {
    let mut magic = [0u8; 8];
    std::fs::File::open(path)
        .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut magic))
        .is_ok()
        && &magic == files::format::MAGIC
}

fn inspect_encrypted(t: &Texts, lang: Lang, path: &Path) -> CliResult {
    let header = match files::inspect(path) {
        Err(pqkeep::Error::Unsupported) => return super::inspect_v2::print(t, lang, path),
        other => other.map_err(|e| Failure::from_error(&e, lang))?,
    };
    println!("{}: {}", t.lbl_type, t.type_encrypted);
    let content = match header.content {
        Content::File => t.content_file,
        Content::Directory => t.content_dir,
        Content::Stream => t.content_stream,
    };
    println!("{}: {content}", t.lbl_content);
    match header.mode {
        HeaderMode::Passphrase { params, .. } => {
            println!("{}: {}", t.lbl_mode, t.mode_passphrase);
            let (m, i, p) = (params.memory_kib, params.iterations, params.parallelism);
            println!("{}: m={m} KiB, t={i}, p={p}", t.lbl_kdf);
        }
        HeaderMode::Recipient {
            algorithm,
            recipient_id,
            ..
        } => {
            println!("{}: {}", t.lbl_mode, t.mode_recipient);
            println!("{}: {}", t.lbl_algorithm, KeyAlgorithm::Kem(algorithm).id());
            let hex = envelope::hex_encode(&recipient_id);
            println!("{}: {}", t.lbl_recipient, fingerprint(&hex));
        }
    }
    Ok(())
}
