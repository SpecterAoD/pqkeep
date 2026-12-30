//! Do branches, addresses or run time depend on secrets? See `docs/SECRET_TIMING.md`; usually started by
//! `scripts/secret_timing.py`.
//!
//! `list`, `check CASE` (only under Valgrind), `time [CASE ...]` (statistical, never under Valgrind)

mod checks;
mod controls;
mod memcheck;
mod paths;
mod timed;
mod welch;

use std::process::ExitCode;

#[global_allocator]
static ALLOCATOR: secretrun::SecretAlloc = secretrun::SecretAlloc::system();

/// Name and body of a case.
type Case = (&'static str, fn());

fn cases() -> impl Iterator<Item = Case> {
    [controls::CASES, checks::CASES, paths::CASES]
        .into_iter()
        .flatten()
        .copied()
}

fn check(name: &str) -> Result<(), String> {
    let (_, body) = cases().find(|case| case.0 == name).ok_or("unknown case")?;
    if !memcheck::active() {
        return Err("not running under Valgrind: nothing would be checked".into());
    }
    // Address of a known symbol, so that the driver can find the reported instructions in the file.
    println!("anchor {:#x}", pqkeep_timing_anchor as *const () as usize);
    body();
    println!("done {name}");
    Ok(())
}

/// Measures the controls and the wanted cases (none named: all).
fn time(wanted: &[&str]) -> Result<(), String> {
    let selected =
        |name: &str| wanted.is_empty() || wanted.contains(&name) || name.starts_with("control-");
    let mut controls_hold = true;
    for (name, samples, prepare) in timed::CASES {
        if !selected(name) {
            continue;
        }
        let result = welch::measure(*samples, &mut *prepare());
        println!("{name}: {result}");
        if name.starts_with("control-") {
            controls_hold &= result.outcome
                == match name.ends_with("-leaks") {
                    true => welch::Outcome::Reported,
                    false => welch::Outcome::NotReported,
                };
        }
    }
    match controls_hold {
        true => Ok(()),
        false => Err("inconclusive: a control did not behave as required".into()),
    }
}

#[unsafe(no_mangle)]
extern "C" fn pqkeep_timing_anchor() {}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = match args[..] {
        ["list"] => {
            cases().for_each(|case| println!("{}", case.0));
            Ok(())
        }
        ["check", name] => check(name),
        ["time", ref wanted @ ..] => time(wanted),
        _ => Err("usage: list | check CASE | time [CASE ...]".into()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::from(2)
        }
    }
}
