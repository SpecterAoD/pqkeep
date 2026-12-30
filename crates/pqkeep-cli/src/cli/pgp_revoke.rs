//! `pgp revoke` (#650): revocation certificate for the own `OpenPGP` key.

use clap::{ArgMatches, Command, builder::PossibleValue};
use pqkeep_cli::openpgp::RevocationReason;

use super::args::opt;
use super::io::{CliResult, Failure, code};
use super::pgp_cmd::{keyed_command, out, path_of, print_fingerprint, unlocked};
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
