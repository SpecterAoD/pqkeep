//! RFC 9980 `OpenPGP` (#479). Keys only in the PQKeep container; foreign data reaches rPGP only
//! after the pre-filter; only ML-DSA-65+Ed25519 with ML-KEM-768+X25519 or, chosen with
//! `--level 5`, ML-DSA-87+Ed448 with ML-KEM-1024+X448 (#501).

use std::path::{Path, PathBuf};

use clap::{ArgAction, ArgMatches, Command, value_parser};
use pqkeep_cli::envelope::time;
use pqkeep_cli::openpgp::MAX_VALID_DAYS;
use pqkeep_cli::{PGP_HYBRID, PGP_HYBRID_LEVEL5};

use super::args::{base, example, flag, min_bits, opt, out_args, path, profile};
use super::io::{CliResult, Failure, code};
use super::text;

const ABOUT: &str = "OpenPGP per RFC 9980 (ML-DSA-65+Ed25519, ML-KEM-768+X25519; keys with --level 5: ML-DSA-87+Ed448, ML-KEM-1024+X448); other algorithms are refused.";

pub(super) fn file_arg(id: &'static str, help: &'static str) -> clap::Arg {
    opt(id, help)
        .required(true)
        .value_parser(value_parser!(PathBuf))
}

fn unlock_args(cmd: Command) -> Command {
    cmd.arg(file_arg("key", "PQKeep key file (OpenPGP)").short('k'))
        .arg(flag("passphrase-stdin", text::ARG_PASSPHRASE_STDIN))
}

/// A command with `--key`.
pub(super) fn keyed_command(name: &'static str, about: &'static str, line: &str) -> Command {
    unlock_args(base(name, about, &with_note(line)))
}

pub(super) fn with_note(line: &str) -> String {
    format!("{}\n\n{}", ABOUT, example(line))
}

fn keygen_command() -> Command {
    let about = "Create an OpenPGP key in a PQKeep container (name e.g. \"Name <mail>\")";
    let example = example("pgp keygen -n \"Server <server@example.org>\" -o pgp.key.json");
    base("keygen", about, &example)
        .arg(opt("name", text::ARG_NAME).short('n'))
        .arg(opt("organization", text::ARG_ORG))
        .arg(opt("company", text::ARG_COMPANY))
        .arg(opt("department", text::ARG_DEPARTMENT))
        .arg(opt("account-type", text::ARG_ACCOUNT_TYPE))
        .arg(profile())
        .arg(
            opt("level", "NIST security level: 3 (ML-DSA-65, ML-KEM-768; default) or 5 (ML-DSA-87, ML-KEM-1024)")
                .default_value("3")
                .value_parser(["3", "5"]),
        )
        .args(out_args(true))
        .arg(flag("passphrase-stdin", text::ARG_PASSPHRASE_STDIN))
        .arg(min_bits())
}

pub(super) fn out() -> clap::Arg {
    file_arg("out", "Output file").short('o')
}

fn source() -> clap::Arg {
    path("source", "Source file")
}

/// Commands with a key: export, decrypt, sign.
fn keyed_commands() -> [Command; 3] {
    let export = "Export the public certificate (ASCII armor)";
    let decrypt = "Decrypt file";
    let sign = "Create a detached signature";
    [
        keyed_command("export", export, "pgp export -k pgp.key.json -o server.asc")
        .arg(out())
        .arg(
            opt(
                "valid-days",
"The certificate expires this many days from now (1–730, default 730 = two years); a new export extends it",
            )
            .value_name("DAYS")
            .value_parser(value_parser!(u32).range(1..=i64::from(MAX_VALID_DAYS))),
        ),
        keyed_command("decrypt", decrypt, "pgp decrypt report.pgp -k pgp.key.json -o report.pdf")
        .arg(source())
        .arg(out())
        .arg(
            opt(
                "verify-with",
                "Signer certificate: write the output only if it signed the message",
            )
            .value_name("CERT")
            .value_parser(value_parser!(PathBuf)),
        ),
        keyed_command("sign", sign, "pgp sign report.pdf -k pgp.key.json -o report.sig")
        .arg(source())
        .arg(out()),
    ]
}

/// Commands with certificates: encrypt, verify.
fn certificate_commands() -> [Command; 2] {
    let encrypt = "Encrypt file (binary, SEIPD v2)";
    let verify = "Verify a detached signature";
    let recipient = file_arg("recipient", "Recipient certificate (repeatable)");
    let cert = file_arg("cert", "Signer certificate");
    [
        base(
            "encrypt",
            encrypt,
            &with_note("pgp encrypt report.pdf -r server.asc -o report.pgp"),
        )
        .arg(source())
        .arg(out())
        .arg(recipient.short('r').action(ArgAction::Append))
        .arg(
            opt(
                "sign-with",
                "PQKeep key file (OpenPGP): also sign, inside the message",
            )
            .value_name("KEY")
            .value_parser(value_parser!(PathBuf)),
        )
        .arg(flag("passphrase-stdin", text::ARG_PASSPHRASE_STDIN).requires("sign-with")),
        base(
            "verify",
            verify,
            &with_note("pgp verify report.pdf -s report.sig -c server.asc"),
        )
        .arg(source())
        .arg(file_arg("signature", "Signature file").short('s'))
        .arg(cert.short('c'))
        .arg(flag(
            "strict",
            "Also refuse older signatures if the key has since expired or been revoked",
        )),
    ]
}

pub(super) fn command() -> Command {
    base(
        "pgp",
        "OpenPGP with post-quantum hybrid (RFC 9980)",
        "Example: pqkeep pgp keygen -n \"Server <server@example.org>\" -o pgp.key.json; pqkeep pgp export -k pgp.key.json -o server.asc; pqkeep pgp encrypt SOURCE -r server.asc -o FILE.pgp", )
    .subcommand_required(true)
    .arg_required_else_help(true)
    .subcommand(keygen_command())
    .subcommands(keyed_commands())
    .subcommands(certificate_commands())
    .subcommand(super::pgp_revoke::command())
    .subcommand(super::pgp_revoke::add_command())
}

pub(super) fn path_of<'a>(m: &'a ArgMatches, id: &str) -> CliResult<&'a PathBuf> {
    m.get_one::<PathBuf>(id)
        .ok_or_else(|| Failure::new(code::USAGE, ""))
}

/// Load the key named by the option `id`, check its type, unlock; returns creation time and name.
pub(super) fn unlocked(
    m: &ArgMatches,
    id: &str,
) -> CliResult<(pqkeep_cli::envelope::UnlockedKey, u32, String)> {
    let fail = |e: pqkeep_cli::Error| Failure::from_error(&e);
    let path: &Path = path_of(m, id)?;
    let key = super::unlock::load(path)?;
    if ![PGP_HYBRID, PGP_HYBRID_LEVEL5].contains(&key.algorithm()) {
        return Err(fail(pqkeep_cli::Error::InvalidInput { field: "key" }));
    }
    let created = pqkeep_cli::openpgp::created_secs(key.created_utc()).map_err(fail)?;
    let name = key.metadata().name.clone();
    let unlocked = super::unlock::open_key(m, &key)?;
    Ok((unlocked, created, name))
}

/// Commands with an unlocked key.
fn run_keyed(name: &str, args: &ArgMatches) -> CliResult {
    let fail = |e: pqkeep_cli::Error| Failure::from_error(&e);
    let (key, created, user) = unlocked(args, "key")?;
    let out = path_of(args, "out")?;
    match name {
        "export" => {
            let days = args.get_one::<u32>("valid-days").copied();
            let days = days.unwrap_or(MAX_VALID_DAYS);
            let end =
                pqkeep_cli::openpgp::pgp_export(&key, created, &user, days, out).map_err(fail)?;
            print_fingerprint(&key.public_key, created)?;
            return out!("Valid until: {}", time::format_unix(end.into()));
        }
        "decrypt" => {
            let source = path_of(args, "source")?;
            if let Some(certificate) = args.get_one::<PathBuf>("verify-with") {
                let fingerprint = pqkeep_cli::openpgp::pgp_decrypt_verify_file(
                    source,
                    out,
                    &key,
                    created,
                    certificate,
                )
                .map_err(fail)?;
                return out!("[VERIFIED] {fingerprint}");
            }
            let message =
                pqkeep_cli::openpgp::pgp_decrypt_file(source, out, &key, created).map_err(fail)?;
            if message.unverified_signature {
                note!("{}: {}", text::MSG_WARNING, super::pgp_messages::UNVERIFIED);
            }
            return Ok(());
        }
        _ => pqkeep_cli::openpgp::pgp_sign_file(path_of(args, "source")?, out, &key, created),
    }
    .map_err(fail)
}

/// Encrypt, with `--sign-with` also sign.
fn run_encrypt(args: &ArgMatches) -> CliResult {
    let recipients: Vec<&Path> = args
        .get_many::<PathBuf>("recipient")
        .ok_or_else(|| Failure::new(code::USAGE, ""))?
        .map(PathBuf::as_path)
        .collect();
    let (source, out) = (path_of(args, "source")?, path_of(args, "out")?);
    if args.contains_id("sign-with") {
        let (key, created, _) = unlocked(args, "sign-with")?;
        pqkeep_cli::openpgp::pgp_encrypt_sign_file(source, out, &recipients, &key, created)
    } else {
        pqkeep_cli::openpgp::pgp_encrypt_file(source, out, &recipients)
    }
    .map_err(|e| Failure::from_error(&e))
}

/// Print the `OpenPGP` v6 fingerprint (without unlocking).
pub(super) fn print_fingerprint(public: &[u8], created: u32) -> CliResult {
    let fingerprint = pqkeep_cli::openpgp::pgp_key::fingerprint(public, created)
        .map_err(|e| Failure::from_error(&e))?;
    out!("OpenPGP fingerprint: {fingerprint}")
}

pub(super) fn run(m: &ArgMatches) -> CliResult {
    let fail = |e: pqkeep_cli::Error| Failure::from_error(&e);
    match m.subcommand() {
        Some(("keygen", args)) => {
            let level5 = args
                .get_one::<String>("level")
                .is_some_and(|level| level == "5");
            let algorithm = if level5 {
                PGP_HYBRID_LEVEL5
            } else {
                PGP_HYBRID
            };
            let key = super::keys::protect_new(args, algorithm, None)?;
            let created = pqkeep_cli::openpgp::created_secs(key.created_utc()).map_err(fail)?;
            print_fingerprint(key.public_key(), created)
        }
        Some((name @ ("export" | "decrypt" | "sign"), args)) => run_keyed(name, args),
        Some(("revoke", args)) => super::pgp_revoke::run(args),
        Some(("add-revocation", args)) => super::pgp_revoke::run_add(args),
        Some(("encrypt", args)) => run_encrypt(args),
        Some(("verify", args)) => {
            let verify = if args.get_flag("strict") {
                pqkeep_cli::openpgp::pgp_verify_file_strict
            } else {
                pqkeep_cli::openpgp::pgp_verify_file
            };
            let fingerprint = verify(
                path_of(args, "source")?,
                path_of(args, "signature")?,
                path_of(args, "cert")?,
            )
            .map_err(fail)?;
            out!("[VERIFIED] {fingerprint}")
        }
        _ => Err(Failure::new(code::USAGE, "")),
    }
}
