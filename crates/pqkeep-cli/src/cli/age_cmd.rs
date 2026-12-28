//! Hybrid age file profile `mlkem768x25519` (#478). Identities live only in the PQKeep key container
//! (passphrase, Argon2id), never in plaintext.

use std::path::PathBuf;

use clap::{ArgAction, ArgMatches, Command, value_parser};
use pqkeep_cli::age::age_key;

use super::args::{base, example, flag, min_bits, opt, out_args, path, profile};
use super::io::{CliResult, Failure, code};
use super::text;

const ABOUT: &str =
    "age format with mlkem768x25519. Keys live only protected in the PQKeep container.";

fn source() -> clap::Arg {
    path("source", "Source file")
}

fn target() -> clap::Arg {
    opt("out", "Output file")
        .short('o')
        .required(true)
        .value_parser(value_parser!(PathBuf))
}

fn key_arg() -> clap::Arg {
    opt("key", "PQKeep key file of the age identity")
        .short('k')
        .required(true)
        .value_parser(value_parser!(PathBuf))
}

/// Shared arguments for new keys.
fn new_key(cmd: Command) -> Command {
    cmd.arg(opt("name", text::ARG_NAME).short('n'))
        .arg(opt("organization", text::ARG_ORG))
        .arg(opt("company", text::ARG_COMPANY))
        .arg(opt("department", text::ARG_DEPARTMENT))
        .arg(opt("account-type", text::ARG_ACCOUNT_TYPE))
        .arg(profile())
        .args(out_args(true))
        .arg(flag("passphrase-stdin", text::ARG_PASSPHRASE_STDIN))
        .arg(min_bits())
}

fn with_note(line: &str) -> String {
    format!("{}\n\n{}", ABOUT, example(line))
}

fn keygen_command() -> Command {
    let about = "Create an age identity in a PQKeep key container";
    let example = example("age keygen -n Server -o age.key.json");
    new_key(base("keygen", about, &example))
}

fn import_command() -> Command {
    let about = "Move an existing plaintext age identity once into a PQKeep key container";
    let identity = "Plaintext identity file (owner-only)";
    let example = example("age import --identity age.txt -n Server -o age.key.json");
    new_key(base("import", about, &example)).arg(
        opt("identity", identity)
            .required(true)
            .value_parser(value_parser!(PathBuf)),
    )
}

fn recipient_command() -> Command {
    let about =
        "Show the age recipient (age1pq1…) of a key file; the passphrase authenticates the file";
    let example = example("age recipient age.key.json");
    base("recipient", about, &example)
        .arg(path("key", "Key file"))
        .arg(flag("passphrase-stdin", text::ARG_PASSPHRASE_STDIN))
}

fn encrypt_command() -> Command {
    let recipient = "Hybrid age recipient (repeatable)";
    base(
        "encrypt",
        "Encrypt file",
        &with_note("age encrypt report.pdf --recipient age1pq1… -o report.age"),
    )
    .arg(source())
    .arg(
        opt("recipient", recipient)
            .required(true)
            .action(ArgAction::Append),
    )
    .arg(target())
}

fn decrypt_command() -> Command {
    base(
        "decrypt",
        "Decrypt file",
        &with_note("age decrypt report.age -k age.key.json -o report.pdf"),
    )
    .arg(source())
    .arg(key_arg())
    .arg(target())
    .arg(flag("passphrase-stdin", text::ARG_PASSPHRASE_STDIN))
}

pub(super) fn command() -> Command {
    let example = "Example: pqkeep age keygen -n Server -o age.key.json; pqkeep age encrypt SOURCE --recipient age1pq1… -o FILE.age";
    base("age", "Hybrid age files", example)
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommands([
            keygen_command(),
            import_command(),
            recipient_command(),
            encrypt_command(),
            decrypt_command(),
        ])
}

fn path_of<'a>(m: &'a ArgMatches, id: &str) -> CliResult<&'a PathBuf> {
    m.get_one::<PathBuf>(id)
        .ok_or_else(|| Failure::new(code::USAGE, ""))
}

fn print_recipient(public: &[u8]) -> CliResult {
    let recipient = age_key::recipient(public).map_err(|e| Failure::from_error(&e))?;
    out!("age recipient: {recipient}")
}

pub(super) fn run(m: &ArgMatches) -> CliResult {
    let fail = |e: pqkeep_cli::Error| Failure::from_error(&e);
    match m.subcommand() {
        Some(("keygen", args)) => {
            let key = super::keys::protect_new(args, pqkeep_cli::AGE_HYBRID, None)?;
            print_recipient(key.public_key())
        }
        Some(("import", args)) => {
            let seed =
                pqkeep_cli::age::age_import_identity(path_of(args, "identity")?).map_err(fail)?;
            let key = super::keys::protect_new(args, pqkeep_cli::AGE_HYBRID, Some(seed))?;
            print_recipient(key.public_key())?;
            note!("Note: now remove the plaintext identity file; PQKeep only uses the container.");
            Ok(())
        }
        Some(("recipient", args)) => {
            let key = super::unlock::load(path_of(args, "key")?)?;
            if key.algorithm() != pqkeep_cli::AGE_HYBRID {
                return Err(fail(pqkeep_cli::Error::InvalidInput { field: "key" }));
            }
            // Only unlocking shows that the public key belongs to the private one (#336).
            super::unlock::open_key(args, &key)?;
            print_recipient(key.public_key())
        }
        Some(("encrypt", args)) => {
            let recipients: Vec<&str> = args
                .get_many::<String>("recipient")
                .ok_or_else(|| Failure::new(code::USAGE, ""))?
                .map(String::as_str)
                .collect();
            pqkeep_cli::age::age_encrypt_file(
                path_of(args, "source")?,
                path_of(args, "out")?,
                &recipients,
            )
            .map_err(fail)
        }
        Some(("decrypt", args)) => {
            let key = super::unlock::load_key(args, path_of(args, "key")?)?;
            pqkeep_cli::age::age_decrypt_file(path_of(args, "source")?, path_of(args, "out")?, &key)
                .map_err(fail)
        }
        _ => Err(Failure::new(code::USAGE, "")),
    }
}
