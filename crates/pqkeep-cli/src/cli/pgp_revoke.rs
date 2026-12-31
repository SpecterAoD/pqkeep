//! `pgp revoke` (#650): revocation certificate for the own `OpenPGP` key; `pgp add-revocation` (#659): add it to
//! the certificate.

use clap::{ArgMatches, Command, builder::PossibleValue};
use pqkeep_cli::openpgp::RevocationReason;

use super::args::{base, opt};
use super::io::{CliResult, Failure, code};
use super::pgp_cmd::{
    file_arg, keyed_command, out, path_of, print_fingerprint, unlocked, with_note,
};
use super::text;

const NOTE: &str = "this file makes the key unusable for everyone who receives it, and that cannot be undone; it has no effect until others have it – keep it safe until then";

pub(super) fn command() -> Command {
    let reason = opt(
        "reason",
        "Why the key is revoked; decides about signatures made before",
    )
    .required(true)
    .value_parser([
        PossibleValue::new("compromised")
            .help("Someone else has or may have the key: all signatures become invalid"),
        PossibleValue::new("superseded")
            .help("Replaced by a new key: signatures made before the revocation stay valid"),
        PossibleValue::new("retired")
            .help("No longer used: signatures made before the revocation stay valid"),
    ]);
    keyed_command(
        "revoke",
        "Create a revocation certificate for the own key",
        "pgp revoke -k pgp.key.json --reason compromised -o revocation.asc",
    )
    .arg(reason)
    .arg(out())
}

pub(super) fn run(args: &ArgMatches) -> CliResult {
    let reason = match args.get_one::<String>("reason").map(String::as_str) {
        Some("compromised") => RevocationReason::Compromised,
        Some("superseded") => RevocationReason::Superseded,
        Some("retired") => RevocationReason::Retired,
        _ => return Err(Failure::new(code::USAGE, "")),
    };
    let (key, created, _) = unlocked(args, "key")?;
    pqkeep_cli::openpgp::pgp_revoke(&key, created, reason, path_of(args, "out")?)
        .map_err(|e| Failure::from_error(&e))?;
    print_fingerprint(&key.public_key, created)?;
    note!("{}: {NOTE}", text::MSG_WARNING);
    Ok(())
}

pub(super) fn add_command() -> Command {
    base(
        "add-revocation",
        "Add a revocation to a certificate and write the result as a new file",
        &with_note("pgp add-revocation -c server.asc --revocation revocation.asc -o revoked.asc"),
    )
    .arg(file_arg("cert", "Certificate of the revoked key").short('c'))
    .arg(file_arg(
        "revocation",
        "File from `pgp revoke` or a revoked certificate of the same key",
    ))
    .arg(out())
}

pub(super) fn run_add(args: &ArgMatches) -> CliResult {
    let fingerprint = pqkeep_cli::openpgp::pgp_add_revocation(
        path_of(args, "cert")?,
        path_of(args, "revocation")?,
        path_of(args, "out")?,
    )
    .map_err(|e| Failure::from_error(&e))?;
    out!("OpenPGP fingerprint: {fingerprint}")
}
