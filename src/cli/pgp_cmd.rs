//! DE: `OpenPGP` nach RFC 9980 (#479). Schlüssel nur im PQKeep-Container; fremde Daten erst nach
//!     der Vorprüfung an rPGP; nur ML-DSA-65+Ed25519 und ML-KEM-768+X25519.
//! EN: RFC 9980 `OpenPGP` (#479). Keys only in the PQKeep container; foreign data reaches rPGP only
//!     after the pre-filter; only ML-DSA-65+Ed25519 and ML-KEM-768+X25519.

use std::path::{Path, PathBuf};

use clap::{ArgAction, ArgMatches, Command, value_parser};
use pqkeep::crypto::KeyAlgorithm;
use pqkeep::security::Lang;

use super::args::{base, example, flag, min_bits, opt, out_args, path, profile};
use super::io::{CliResult, Failure, code};
use super::text::{Texts, texts};

fn de(lang: Lang, de: &'static str, en: &'static str) -> &'static str {
    if lang == Lang::De { de } else { en }
}

fn about(lang: Lang) -> &'static str {
    de(
        lang,
        "OpenPGP nach RFC 9980 (ML-DSA-65+Ed25519, ML-KEM-768+X25519); andere Verfahren werden abgelehnt.",
        "OpenPGP per RFC 9980 (ML-DSA-65+Ed25519, ML-KEM-768+X25519); other algorithms are refused.",
    )
}

fn file_arg(id: &'static str, lang: Lang, de_text: &'static str, en: &'static str) -> clap::Arg {
    opt(id, de(lang, de_text, en))
        .required(true)
        .value_parser(value_parser!(PathBuf))
}

fn unlock_args(cmd: Command, lang: Lang) -> Command {
    let t = texts(lang);
    cmd.arg(
        file_arg(
            "key",
            lang,
            "PQKeep-Schlüsseldatei (OpenPGP)",
            "PQKeep key file (OpenPGP)",
        )
        .short('k'),
    )
    .arg(flag("passphrase-stdin", t.arg_passphrase_stdin))
}

fn with_note(lang: Lang, line: &str) -> String {
    format!("{}\n\n{}", about(lang), example(lang, line))
}

fn keygen_command(lang: Lang) -> Command {
    let t = texts(lang);
    let about = de(
        lang,
        "OpenPGP-Schlüssel im PQKeep-Container erzeugen (Name z. B. \"Name <mail>\")",
        "Create an OpenPGP key in a PQKeep container (name e.g. \"Name <mail>\")",
    );
    let example = example(
        lang,
        "pgp keygen -n \"Server <server@example.org>\" -o pgp.key.json",
    );
    base("keygen", about, &example, lang)
        .arg(opt("name", t.arg_name).short('n'))
        .arg(opt("organization", t.arg_org))
        .arg(opt("company", t.arg_company))
        .arg(opt("department", t.arg_department))
        .arg(opt("account-type", t.arg_account_type))
        .arg(profile(lang))
        .args(out_args(lang, true))
        .arg(flag("passphrase-stdin", t.arg_passphrase_stdin))
        .arg(min_bits(lang))
}

fn out(lang: Lang) -> clap::Arg {
    file_arg("out", lang, "Zieldatei", "Output file").short('o')
}

fn source(lang: Lang) -> clap::Arg {
    path("source", de(lang, "Quelldatei", "Source file"))
}

/// DE/EN: Befehle mit Schlüssel: export, decrypt, sign / commands with a key.
fn keyed_commands(lang: Lang) -> [Command; 3] {
    let export = de(
        lang,
        "Öffentliches Zertifikat (ASCII-Armor) exportieren",
        "Export the public certificate (ASCII armor)",
    );
    let decrypt = de(lang, "Datei entschlüsseln", "Decrypt file");
    let sign = de(
        lang,
        "Abgetrennte Signatur erzeugen",
        "Create a detached signature",
    );
    [
        unlock_args(
            base(
                "export",
                export,
                &with_note(lang, "pgp export -k pgp.key.json -o server.asc"),
                lang,
            ),
            lang,
        )
        .arg(out(lang)),
        unlock_args(
            base(
                "decrypt",
                decrypt,
                &with_note(lang, "pgp decrypt report.pgp -k pgp.key.json -o report.pdf"),
                lang,
            ),
            lang,
        )
        .arg(source(lang))
        .arg(out(lang)),
        unlock_args(
            base(
                "sign",
                sign,
                &with_note(lang, "pgp sign report.pdf -k pgp.key.json -o report.sig"),
                lang,
            ),
            lang,
        )
        .arg(source(lang))
        .arg(out(lang)),
    ]
}

/// DE/EN: Befehle mit Zertifikaten: encrypt, verify / commands with certificates.
fn certificate_commands(lang: Lang) -> [Command; 2] {
    let encrypt = de(
        lang,
        "Datei verschlüsseln (binär, SEIPD v2)",
        "Encrypt file (binary, SEIPD v2)",
    );
    let verify = de(
        lang,
        "Abgetrennte Signatur prüfen",
        "Verify a detached signature",
    );
    let recipient = file_arg(
        "recipient",
        lang,
        "Zertifikat des Empfängers (wiederholbar)",
        "Recipient certificate (repeatable)",
    );
    let cert = file_arg(
        "cert",
        lang,
        "Zertifikat des Unterzeichners",
        "Signer certificate",
    );
    [
        base("encrypt", encrypt, &with_note(lang, "pgp encrypt report.pdf -r server.asc -o report.pgp"), lang)
            .arg(source(lang))
            .arg(out(lang))
            .arg(recipient.short('r').action(ArgAction::Append)),
        base("verify", verify, &with_note(lang, "pgp verify report.pdf -s report.sig -c server.asc"), lang)
            .arg(source(lang))
            .arg(file_arg("signature", lang, "Signaturdatei", "Signature file").short('s'))
            .arg(cert.short('c'))
            .arg(flag(
                "strict",
                de(
                    lang,
                    "Auch ältere Signaturen ablehnen, wenn der Schlüssel inzwischen abgelaufen oder widerrufen ist",
                    "Also refuse older signatures if the key has since expired or been revoked",
                ),
            )),
    ]
}

pub(super) fn command(lang: Lang) -> Command {
    base(
        "pgp",
        de(
            lang,
            "OpenPGP mit Post-Quanten-Hybrid (RFC 9980)",
            "OpenPGP with post-quantum hybrid (RFC 9980)",
        ),
        de(
            lang,
            "Beispiel: pqkeep pgp keygen -n \"Server <server@example.org>\" -o pgp.key.json; pqkeep pgp export -k pgp.key.json -o server.asc; pqkeep pgp encrypt QUELLE -r server.asc -o DATEI.pgp",
            "Example: pqkeep pgp keygen -n \"Server <server@example.org>\" -o pgp.key.json; pqkeep pgp export -k pgp.key.json -o server.asc; pqkeep pgp encrypt SOURCE -r server.asc -o FILE.pgp",
        ),
        lang,
    )
    .subcommand_required(true)
    .arg_required_else_help(true)
    .subcommand(keygen_command(lang))
    .subcommands(keyed_commands(lang))
    .subcommands(certificate_commands(lang))
}

fn path_of<'a>(m: &'a ArgMatches, id: &str) -> CliResult<&'a PathBuf> {
    m.get_one::<PathBuf>(id)
        .ok_or_else(|| Failure::new(code::USAGE, ""))
}

/// DE: Schlüssel laden, Typ prüfen, entsperren; liefert Erstellzeit und Namen.
/// EN: Load the key, check its type, unlock; returns creation time and name.
fn unlocked(
    t: &Texts,
    lang: Lang,
    m: &ArgMatches,
) -> CliResult<(pqkeep::envelope::UnlockedKey, u32, String)> {
    let fail = |e: pqkeep::Error| Failure::from_error(&e, lang);
    let path: &Path = path_of(m, "key")?;
    let (key, _) = pqkeep::envelope::load(path).map_err(fail)?;
    if key.algorithm() != KeyAlgorithm::PgpHybrid {
        return Err(fail(pqkeep::Error::InvalidInput { field: "key" }));
    }
    let created = pqkeep::openpgp::created_secs(key.created_utc()).map_err(fail)?;
    let name = key.metadata().name.clone();
    let unlocked = super::unlock::open_key(t, lang, m, &key)?;
    Ok((unlocked, created, name))
}

/// DE/EN: Befehle mit entsperrtem Schlüssel / commands with an unlocked key.
fn run_keyed(t: &Texts, lang: Lang, name: &str, args: &ArgMatches) -> CliResult {
    let fail = |e: pqkeep::Error| Failure::from_error(&e, lang);
    let (key, created, user) = unlocked(t, lang, args)?;
    let out = path_of(args, "out")?;
    match name {
        "export" => pqkeep::openpgp::pgp_export(&key, created, &user, out).and_then(|()| {
            let fingerprint = pqkeep::crypto::pgp_key::fingerprint(&key.public_key, created)?;
            println!(
                "{}: {fingerprint}",
                de(lang, "OpenPGP-Fingerabdruck", "OpenPGP fingerprint")
            );
            Ok(())
        }),
        "decrypt" => {
            pqkeep::openpgp::pgp_decrypt_file(path_of(args, "source")?, out, &key, created)
        }
        _ => pqkeep::openpgp::pgp_sign_file(path_of(args, "source")?, out, &key, created),
    }
    .map_err(fail)
}

/// DE/EN: OpenPGP-v6-Fingerabdruck ausgeben (ohne Entsperren) / print the v6 fingerprint.
fn print_fingerprint(lang: Lang, key: &pqkeep::envelope::KeyFile) -> CliResult {
    let fail = |e: pqkeep::Error| Failure::from_error(&e, lang);
    let created = pqkeep::openpgp::created_secs(key.created_utc()).map_err(fail)?;
    let fingerprint =
        pqkeep::crypto::pgp_key::fingerprint(key.public_key(), created).map_err(fail)?;
    println!(
        "{}: {fingerprint}",
        de(lang, "OpenPGP-Fingerabdruck", "OpenPGP fingerprint")
    );
    Ok(())
}

pub(super) fn run(t: &Texts, lang: Lang, m: &ArgMatches) -> CliResult {
    let fail = |e: pqkeep::Error| Failure::from_error(&e, lang);
    match m.subcommand() {
        Some(("keygen", args)) => {
            let key = super::keys::protect_new(t, lang, args, KeyAlgorithm::PgpHybrid, None)?;
            print_fingerprint(lang, &key)
        }
        Some((name @ ("export" | "decrypt" | "sign"), args)) => run_keyed(t, lang, name, args),
        Some(("encrypt", args)) => {
            let recipients: Vec<&Path> = args
                .get_many::<PathBuf>("recipient")
                .ok_or_else(|| Failure::new(code::USAGE, ""))?
                .map(PathBuf::as_path)
                .collect();
            pqkeep::openpgp::pgp_encrypt_file(
                path_of(args, "source")?,
                path_of(args, "out")?,
                &recipients,
            )
            .map_err(fail)
        }
        Some(("verify", args)) => {
            let verify = if args.get_flag("strict") {
                pqkeep::openpgp::pgp_verify_file_strict
            } else {
                pqkeep::openpgp::pgp_verify_file
            };
            let fingerprint = verify(
                path_of(args, "source")?,
                path_of(args, "signature")?,
                path_of(args, "cert")?,
            )
            .map_err(fail)?;
            println!("[VERIFIED] {fingerprint}");
            Ok(())
        }
        _ => Err(Failure::new(code::USAGE, "")),
    }
}
