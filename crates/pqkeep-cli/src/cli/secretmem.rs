//! `--allow-without-secretmem` (#480): weaker secret memory only by explicit choice, with a warning.

/// Help text of the option.
pub const ARG_HELP: &str = "If memfd_secret is missing or its quota is insufficient: continue with merely locked memory (mlock) – weaker protection (see warning)";

const WARNING: &str = "WARNING: --allow-without-secretmem permits weaker memory protection. If memfd_secret is insufficient, secrets are kept in merely locked memory (mlock): not swapped and not in dumps of the process, but reachable for root and through kernel read bugs. Better raise the memlock limit (docs/INSTALL.md).";

/// Applies the option before any secret is handled.
pub fn configure(allow: bool) {
    if allow {
        note!("{WARNING}");
    }
    pqkeep_cli::crypto::guarded::allow_without_secretmem(allow);
}
