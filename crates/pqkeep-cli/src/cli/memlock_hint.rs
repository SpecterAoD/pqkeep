//! Clear message when locked memory is insufficient (#325): allowed limit, need of the
//! passphrase derivation and remedy. Mandatory locking stays unchanged.

/// Soft `RLIMIT_MEMLOCK` in bytes, `None` = unlimited. `CAP_IPC_LOCK` lifts it for `mlock` only, not for `memfd_secret`.
fn lock_limit() -> Option<u64> {
    rustix::process::getrlimit(rustix::process::Resource::Memlock).current
}

/// Message text.
pub fn message() -> String {
    let allowed = lock_limit().map(|bytes| bytes / (1024 * 1024));
    let allowed = allowed.map_or_else(
        || "no limit set or unknown".to_owned(),
        |mib| format!("allowed: {mib} MiB per user"),
    );
    format!(
        "secret memory could not be locked ({allowed}; passphrases need 256 MiB, profile hardened 1 GiB, plus up to 4.5 MiB of memfd_secret per operation). Fix: raise the memlock limit – limits.d file and log in again, systemd LimitMEMLOCK=, Docker --ulimit memlock=. If the limit is too small for passphrases only: sudo setcap cap_ipc_lock+p \"$(command -v pqkeep)\" (the Debian package does this itself). Weaker and only explicitly: --allow-without-secretmem. See docs/INSTALL.md"
    )
}

#[cfg(test)]
#[path = "memlock_hint_tests.rs"]
mod memlock_hint_tests;
