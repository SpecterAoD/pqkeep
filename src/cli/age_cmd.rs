//! DE: Separates hybrides age-Dateiprofil. EN: Separate hybrid age file profile.

use std::path::PathBuf;

use clap::{ArgAction, ArgMatches, Command, value_parser};
use pqkeep::security::Lang;

use super::args::{base, opt, path};
use super::io::{CliResult, Failure, code};

fn description(lang: Lang) -> &'static str {
    if lang == Lang::De {
        "Separates Format mlkem768x25519; bestehende .pqkf-Dateien bleiben unverändert."
    } else {
        "Separate mlkem768x25519 format; existing .pqkf files remain unchanged."
    }
}

fn root_description(lang: Lang) -> &'static str {
    if lang == Lang::De {
        "Separates Format mlkem768x25519; bestehende .pqkf-Dateien bleiben unverändert.\n\nBeispiel: pqkeep age encrypt QUELLE --recipient EMPFAENGER --out DATEI"
    } else {
        "Separate mlkem768x25519 format; existing .pqkf files remain unchanged.\n\nExample: pqkeep age encrypt SOURCE --recipient RECIPIENT --out FILE"
    }
}

fn source(lang: Lang) -> clap::Arg {
    path(
        "source",
        if lang == Lang::De {
            "Quelldatei"
        } else {
            "Source file"
        },
    )
}

fn target(lang: Lang) -> clap::Arg {
    opt(
        "out",
        if lang == Lang::De {
            "Zieldatei"
        } else {
            "Output file"
        },
    )
    .short('o')
    .required(true)
    .value_parser(value_parser!(PathBuf))
}

fn encrypt_command(lang: Lang) -> Command {
    let recipient = if lang == Lang::De {
        "Hybrider age-Empfänger (wiederholbar)"
    } else {
        "Hybrid age recipient (repeatable)"
    };
    base(
        "encrypt",
        if lang == Lang::De {
            "Datei verschlüsseln"
        } else {
            "Encrypt file"
        },
        description(lang),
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
    let identity = if lang == Lang::De {
        "age-Schlüsseldatei"
    } else {
        "age identity file"
    };
    base(
        "decrypt",
        if lang == Lang::De {
            "Datei entschlüsseln"
        } else {
            "Decrypt file"
        },
        description(lang),
        lang,
    )
    .arg(source(lang))
    .arg(
        opt("identity", identity)
            .required(true)
            .value_parser(value_parser!(PathBuf)),
    )
    .arg(target(lang))
}

pub(super) fn command(lang: Lang) -> Command {
    base(
        "age",
        if lang == Lang::De {
            "Hybride age-Dateien"
        } else {
            "Hybrid age files"
        },
        root_description(lang),
        lang,
    )
    .subcommand_required(true)
    .arg_required_else_help(true)
    .subcommand(encrypt_command(lang))
    .subcommand(decrypt_command(lang))
}

pub(super) fn run(lang: Lang, m: &ArgMatches) -> CliResult {
    let Some((name, args)) = m.subcommand() else {
        return Err(Failure::new(code::USAGE, ""));
    };
    let source = args
        .get_one::<PathBuf>("source")
        .ok_or_else(|| Failure::new(code::USAGE, ""))?;
    let target = args
        .get_one::<PathBuf>("out")
        .ok_or_else(|| Failure::new(code::USAGE, ""))?;
    let result = match name {
        "encrypt" => {
            let recipients = args
                .get_many::<String>("recipient")
                .ok_or_else(|| Failure::new(code::USAGE, ""))?;
            let recipients: Vec<&str> = recipients.map(String::as_str).collect();
            pqkeep::files::age_encrypt_file(source, target, &recipients)
        }
        "decrypt" => {
            let identity = args
                .get_one::<PathBuf>("identity")
                .ok_or_else(|| Failure::new(code::USAGE, ""))?;
            pqkeep::files::age_decrypt_file(source, target, identity)
        }
        _ => return Err(Failure::new(code::USAGE, "")),
    };
    result.map_err(|error| Failure::from_error(&error, lang))
}
