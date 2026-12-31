//! Clear message when locked memory is insufficient (#325): allowed limit, need of the
//! passphrase derivation and remedy. A refused `memfd_secret` gets its own message (#635).
//! Mandatory locking stays unchanged.

/// Soft `RLIMIT_MEMLOCK` in bytes, `None` = unlimited. `CAP_IPC_LOCK` lifts it for `mlock` only, not for the
/// `memfd_secret` memory that PQKeep uses.
fn lock_limit() -> Option<u64> {
    rustix::process::getrlimit(rustix::process::Resource::Memlock).current
}

/// Whether the kernel or a seccomp profile refuses `memfd_secret` itself: the smallest region fails, and not
/// because of the limit.
fn refused() -> bool {
    matches!(
        secretrun::run(secretrun::Limits::kib(16, 64), (), |()| ()),
        Err(secretrun::Error::Map(_))
    )
}

/// Message text.
pub fn message() -> String {
    if refused() {
        return "secret memory is not available: the kernel or a container profile (seccomp) refuses memfd_secret. Fix: Linux 6.5 or newer (older: secretmem.enable=1), a seccomp profile that allows memfd_secret. Weaker and only explicitly: --allow-without-secretmem. See docs/INSTALL.md".to_owned();
    }
    let allowed = lock_limit().map(|bytes| bytes / (1024 * 1024));
    let allowed = allowed.map_or_else(
        || "no limit set or unknown".to_owned(),
        |mib| format!("allowed: {mib} MiB per user"),
    );
    format!(
        "secret memory could not be locked ({allowed}; passphrases need about 260 MiB, profile hardened 1030 MiB). Fix: raise the memlock limit – limits.d file and log in again, systemd LimitMEMLOCK=, Docker --ulimit memlock=. Weaker and only explicitly: --allow-without-secretmem. See docs/INSTALL.md"
    )
}

#[cfg(test)]
#[path = "memlock_hint_tests.rs"]
mod memlock_hint_tests;
