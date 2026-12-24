//! Hybrid age file profile `mlkem768x25519` (#478). Identities live only in the PQKeep key container
//! (passphrase, Argon2id), never in plaintext.

use std::path::PathBuf;

use clap::{ArgAction, ArgMatches, Command, value_parser};
use pqkeep::crypto::age_key;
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
        "age-Format mit mlkem768x25519. Schlüssel liegen nur geschützt im PQKeep-Container.",
        "age format with mlkem768x25519. Keys live only protected in the PQKeep container.",
    )
}

fn source(lang: Lang) -> clap::Arg {
    path("source", de(lang, "Quelldatei", "Source file"))
}

fn target(lang: Lang) -> clap::Arg {
    opt("out", de(lang, "Zieldatei", "Output file"))
        .short('o')
        .required(true)
        .value_parser(value_parser!(PathBuf))
}

fn key_arg(lang: Lang) -> clap::Arg {
    opt(
        "key",
        de(
            lang,
            "PQKeep-Schlüsseldatei der age-Identität",
            "PQKeep key file of the age identity",
        ),
    )
    .short('k')
    .required(true)
    .value_parser(value_parser!(PathBuf))
}

/// DE: Gemeinsame Argumente für neue Schlüssel. EN: Shared arguments for new keys.
fn new_key(cmd: Command, lang: Lang) -> Command {
    let t = texts(lang);
    cmd.arg(opt("name", t.arg_name).short('n'))
        .arg(opt("organization", t.arg_org))
        .arg(opt("company", t.arg_company))
        .arg(opt("department", t.arg_department))
        .arg(opt("account-type", t.arg_account_type))
        .arg(profile(lang))
        .args(out_args(lang, true))
        .arg(flag("passphrase-stdin", t.arg_passphrase_stdin))
        .arg(min_bits(lang))
}

fn with_note(lang: Lang, line: &str) -> String {
    format!("{}\n\n{}", about(lang), example(lang, line))
}

fn keygen_command(lang: Lang) -> Command {
    let about = de(
        lang,
        "age-Identität im PQKeep-Schlüsselcontainer erzeugen",
        "Create an age identity in a PQKeep key container",
    );
    let example = example(lang, "age keygen -n Server -o age.key.json");
    new_key(base("keygen", about, &example, lang), lang)
}

fn import_command(lang: Lang) -> Command {
    let about = de(
        lang,
        "Vorhandene Klartext-age-Identität einmalig in einen PQKeep-Schlüsselcontainer übernehmen",
        "Move an existing plaintext age identity once into a PQKeep key container",
    );
    let identity = de(
        lang,
        "Klartext-Identitätsdatei (nur Eigentümer lesbar)",
        "Plaintext identity file (owner-only)",
    );
    let example = example(
        lang,
        "age import --identity age.txt -n Server -o age.key.json",
    );
    new_key(base("import", about, &example, lang), lang).arg(
        opt("identity", identity)
            .required(true)
            .value_parser(value_parser!(PathBuf)),
    )
}

fn recipient_command(lang: Lang) -> Command {
    let about = de(
        lang,
        "age-Empfänger (age1pq1…) einer Schlüsseldatei anzeigen",
        "Show the age recipient (age1pq1…) of a key file",
    );
    let example = example(lang, "age recipient age.key.json");
    base("recipient", about, &example, lang)
        .arg(path("key", de(lang, "Schlüsseldatei", "Key file")))
}

fn encrypt_command(lang: Lang) -> Command {
    let recipient = de(
        lang,
        "Hybrider age-Empfänger (wiederholbar)",
        "Hybrid age recipient (repeatable)",
    );
    base(
        "encrypt",
        de(lang, "Datei verschlüsseln", "Encrypt file"),
        &with_note(
            lang,
            "age encrypt report.pdf --recipient age1pq1… -o report.age",
        ),
        lang,
    )
    .arg(source(lang))
    .arg(
        opt("recipient", recipient)
            .required(true)
            .action(ArgAction::Append),
    )
    .arg(target(lang))
}

fn decrypt_command(lang: Lang) -> Command {
    let t = texts(lang);
    base(
        "decrypt",
        de(lang, "Datei entschlüsseln", "Decrypt file"),
        &with_note(lang, "age decrypt report.age -k age.key.json -o report.pdf"),
        lang,
    )
    .arg(source(lang))
    .arg(key_arg(lang))
    .arg(target(lang))
    .arg(flag("passphrase-stdin", t.arg_passphrase_stdin))
}

pub(super) fn command(lang: Lang) -> Command {
    let example = de(
        lang,
        "Beispiel: pqkeep age keygen -n Server -o age.key.json; pqkeep age encrypt QUELLE --recipient age1pq1… -o DATEI.age",
        "Example: pqkeep age keygen -n Server -o age.key.json; pqkeep age encrypt SOURCE --recipient age1pq1… -o FILE.age",
    );
    base(
        "age",
        de(lang, "Hybride age-Dateien", "Hybrid age files"),
        example,
        lang,
    )
    .subcommand_required(true)
    .arg_required_else_help(true)
    .subcommands([
        keygen_command(lang),
        import_command(lang),
        recipient_command(lang),
        encrypt_command(lang),
        decrypt_command(lang),
    ])
}

fn path_of<'a>(m: &'a ArgMatches, id: &str) -> CliResult<&'a PathBuf> {
    m.get_one::<PathBuf>(id)
        .ok_or_else(|| Failure::new(code::USAGE, ""))
}

fn print_recipient(lang: Lang, public: &[u8]) -> CliResult {
    let recipient = age_key::recipient(public).map_err(|e| Failure::from_error(&e, lang))?;
    println!(
        "{}: {recipient}",
        de(lang, "age-Empfänger", "age recipient")
    );
    Ok(())
}

pub(super) fn run(t: &Texts, lang: Lang, m: &ArgMatches) -> CliResult {
    let fail = |e: pqkeep::Error| Failure::from_error(&e, lang);
    match m.subcommand() {
        Some(("keygen", args)) => {
            let key = super::keys::protect_new(t, lang, args, pqkeep::AGE_HYBRID, None)?;
            print_recipient(lang, key.public_key())
        }
        Some(("import", args)) => {
            let seed =
                pqkeep::age::age_import_identity(path_of(args, "identity")?).map_err(fail)?;
            let key = super::keys::protect_new(t, lang, args, pqkeep::AGE_HYBRID, Some(seed))?;
            print_recipient(lang, key.public_key())?;
            eprintln!(
                "{}",
                de(
                    lang,
                    "Hinweis: Die Klartext-Identitätsdatei jetzt sicher entfernen; PQKeep nutzt nur noch den Container.",
                    "Note: now remove the plaintext identity file; PQKeep only uses the container.",
                )
            );
            Ok(())
        }
        Some(("recipient", args)) => {
            let (key, _) = pqkeep::envelope::load(path_of(args, "key")?, &pqkeep::KEY_ALGORITHMS)
                .map_err(fail)?;
            if key.algorithm() != pqkeep::AGE_HYBRID {
                return Err(fail(pqkeep::Error::InvalidInput { field: "key" }));
            }
            print_recipient(lang, key.public_key())
        }
        Some(("encrypt", args)) => {
            let recipients: Vec<&str> = args
                .get_many::<String>("recipient")
                .ok_or_else(|| Failure::new(code::USAGE, ""))?
                .map(String::as_str)
                .collect();
            pqkeep::age::age_encrypt_file(
                path_of(args, "source")?,
                path_of(args, "out")?,
                &recipients,
            )
            .map_err(fail)
        }
        Some(("decrypt", args)) => {
            let key = super::unlock::load_key(t, lang, args, path_of(args, "key")?)?;
            pqkeep::age::age_decrypt_file(path_of(args, "source")?, path_of(args, "out")?, &key)
                .map_err(fail)
        }
        _ => Err(Failure::new(code::USAGE, "")),
    }
}
