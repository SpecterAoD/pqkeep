//! Passphrase commands: validate (check) and passphrase (generate).

use std::io::Write;

use clap::ArgMatches;
use pqkeep::passphrase::Passphrase;
use pqkeep::security::generator::{self, Options};
use pqkeep::security::{self, CheckError, MIN_BITS, MIN_ENTROPY_BITS, Rejection, StrongPassphrase};

use super::io::{CliResult, Failure, code, read_passphrase};
use super::text;

/// Prints all rejection reasons.
fn print_rejection(rejection: &Rejection) {
    eprintln!("{}", text::MSG_REJECTED);
    for reason in &rejection.reasons {
        eprintln!("  - {reason}");
    }
    eprintln!("{}: {}", text::MSG_ENTROPY, rejection.entropy_bits.floor());
}

/// Chosen minimum (`--min-bits`, else 128).
fn min_bits(m: &ArgMatches) -> u32 {
    m.try_get_one::<u32>("min-bits")
        .ok()
        .flatten()
        .copied()
        .unwrap_or(MIN_BITS)
}

/// Check a new passphrase.
pub(super) fn strong(m: &ArgMatches, pass: Passphrase) -> CliResult<StrongPassphrase> {
    StrongPassphrase::with_min_bits(pass, min_bits(m)).map_err(|error| match error {
        CheckError::Rejected(rejection) => {
            print_rejection(&rejection);
            Failure::new(code::WEAK, "")
        }
        CheckError::Failed(error) => Failure::from_error(&error),
    })
}

/// Rating: below 128 too weak, from 128 good, from 192 very strong.
pub(super) fn rating(bits: f64) -> &'static str {
    if bits >= 192.0 {
        text::RATE_STRONG
    } else if bits >= MIN_ENTROPY_BITS {
        text::RATE_GOOD
    } else {
        text::RATE_WEAK
    }
}

/// `pqkeep validate`.
pub fn validate(m: &ArgMatches) -> CliResult {
    let pass = read_passphrase(m.get_flag("passphrase-stdin"), false)?;
    let assessment =
        security::assess_with(&pass, min_bits(m)).map_err(|e| Failure::from_error(&e))?;
    drop(pass);
    if assessment.is_strong() {
        println!("{}", text::MSG_STRONG);
        let bits = assessment.entropy_bits;
        println!("{}: {} – {}", text::MSG_ENTROPY, bits.floor(), rating(bits));
        Ok(())
    } else {
        print_rejection(&Rejection {
            reasons: assessment.reasons,
            entropy_bits: assessment.entropy_bits,
        });
        Err(Failure::new(code::WEAK, ""))
    }
}

/// `pqkeep passphrase`: only the passphrase on stdout, notes on stderr.
pub fn passphrase(m: &ArgMatches) -> CliResult {
    let options = Options {
        length: m
            .get_one::<usize>("count")
            .or_else(|| m.get_one::<usize>("length"))
            .copied()
            .unwrap_or(generator::DEFAULT_LEN),
        exclude_ambiguous: m.get_flag("no-ambiguous"),
    };
    let bits = min_bits(m);
    let needed = generator::min_len(bits);
    if (generator::MIN_LEN..needed).contains(&options.length) {
        return Err(Failure::new(
            code::USAGE,
            format!("{} {needed}", text::MSG_PASS_TOO_SHORT),
        ));
    }
    let generated =
        generator::generate_with(&options, bits).map_err(|e| Failure::from_error(&e))?;
    write_generated(generated.as_ref()).map_err(|e| Failure::from_error(&e.into()))?;
    // Shown as `validate` does (the check's conservative estimate, not the formula value).
    let bits = generated.entropy_bits();
    eprintln!("{}: {} – {}", text::MSG_ENTROPY, bits.floor(), rating(bits));
    eprintln!("{}", text::MSG_GENERATED_HINT);
    Ok(())
}

/// Writes the passphrase straight to the kernel: no copy in the unlocked stdout buffer of std, and
/// no `writeln!`, which would stage it together with the line break.
fn write_generated(pass: &Passphrase) -> std::io::Result<()> {
    let mut out = super::secret_input::stdout_file()?;
    out.write_all(pass.expose_str().as_bytes())?;
    out.write_all(b"\n")
}
