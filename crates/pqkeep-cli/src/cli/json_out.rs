//! Machine-readable output (`--json`, #85): exactly one JSON object on stdout with a stable,
//! versioned schema (`pqkeep-json/1`). Field names and `kind` are English and stable, only
//! `message` follows `--lang`. Even when a command fails a valid object with `"ok": false` and
//! `error` is printed; only errors in the arguments themselves (clap) stay text (exit 2). No
//! secrets. Description: `docs/KEYS.md`.

use clap::{Arg, ArgMatches};
use pqkeep::security::Lang;
use serde_json::{Map, Value, json};

use super::io::{CliResult, Failure, code};

/// Schema identifier; changes only with incompatible changes.
pub const SCHEMA: &str = "pqkeep-json/1";

/// Option `--json`.
pub fn arg(lang: Lang) -> Arg {
    let help = match lang {
        Lang::De => "Ergebnis als JSON auf stdout (Schema pqkeep-json/1, siehe docs/KEYS.md)",
        Lang::En => "Result as JSON on stdout (schema pqkeep-json/1, see docs/KEYS.md)",
    };
    super::args::flag("json", help)
}

/// Is `--json` set?
pub fn wanted(m: &ArgMatches) -> bool {
    matches!(m.try_get_one::<bool>("json"), Ok(Some(true)))
}

/// Stable name per exit code.
pub fn kind(exit: u8) -> &'static str {
    match exit {
        code::OK => "ok",
        code::USAGE => "usage",
        code::DECRYPT => "decrypt_failed",
        code::WEAK => "weak_passphrase",
        code::EXISTS => "target_exists",
        code::INVALID => "invalid_signature",
        code::UNPROTECTED_TARGET => "unprotected_target",
        _ => "error",
    }
}

/// Error object `{code, kind, message}`.
pub fn error(f: &Failure) -> Value {
    json!({ "code": f.code, "kind": kind(f.code), "message": f.message })
}

/// Prints the object and returns the exit code (without a second text message).
pub fn emit(command: &str, body: Map<String, Value>, exit: u8) -> CliResult {
    let mut out = Map::new();
    out.insert("schema".into(), SCHEMA.into());
    out.insert("command".into(), command.into());
    out.insert("ok".into(), (exit == code::OK).into());
    out.insert("exit_code".into(), exit.into());
    out.extend(body);
    println!("{}", Value::Object(out));
    if exit == code::OK {
        Ok(())
    } else {
        Err(Failure::new(exit, ""))
    }
}

/// If a command fails early, print an object with `error`.
pub fn failed(command: &str, f: &Failure) -> CliResult {
    let mut body = Map::new();
    body.insert("error".into(), error(f));
    emit(command, body, f.code)
}

/// Runs `f` in JSON mode: success → data, failure → error object.
pub fn run(command: &str, f: impl FnOnce() -> CliResult<(Map<String, Value>, u8)>) -> CliResult {
    match f() {
        Ok((body, exit)) => emit(command, body, exit),
        Err(e) => failed(command, &e),
    }
}

/// With `--json` report an early error (e.g. "not found") as JSON.
pub fn early(command: &str, m: &ArgMatches, f: Failure) -> Failure {
    if wanted(m) {
        return failed(command, &f).err().unwrap_or(f);
    }
    f
}

#[cfg(test)]
#[path = "json_out_tests.rs"]
mod tests;
