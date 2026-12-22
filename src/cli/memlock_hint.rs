//! DE: Verständliche Meldung, wenn gesperrter Speicher nicht reicht (#325): erlaubtes Limit,
//! Bedarf der Passphrase-Ableitung und Abhilfe. Die Sperrpflicht bleibt unverändert.
//! EN: Clear message when locked memory is insufficient (#325): allowed limit, need of the
//! passphrase derivation and remedy. Mandatory locking stays unchanged.

/// DE: Zweisprachiger Text „Deutsch / English“ (genau ein ` / `) für `localize`.
/// EN: Bilingual text "German / English" (exactly one ` / `) for `localize`.
pub fn message() -> String {
    if false {
        return "Geheimer Speicher konnte nicht gesperrt werden (Windows verweigert das Working Set) / secret memory could not be locked (Windows refused the working set)"
            .to_owned();
    }
    let allowed = pqkeep::hardening::memlock::lock_limit().map(|bytes| bytes / (1024 * 1024));
    let (de, en) = match allowed {
        Some(mib) => (
            format!("erlaubt: {mib} MiB je Benutzer"),
            format!("allowed: {mib} MiB per user"),
        ),
        None => (
            "kein Limit gesetzt oder unbekannt".to_owned(),
            "no limit set or unknown".to_owned(),
        ),
    };
    format!(
        "Geheimer Speicher konnte nicht gesperrt werden ({de}; Passphrasen brauchen 256 MiB, Profil hardened 1 GiB, dazu bis zu 4,5 MiB memfd_secret je Vorgang). Abhilfe: memlock-Limit anheben – limits.d-Datei und neu anmelden, systemd LimitMEMLOCK=, Docker --ulimit memlock=. Reicht das Limit nur für Passphrasen nicht: sudo setcap cap_ipc_lock+p \"$(command -v pqkeep)\" (das Debian-Paket macht das selbst). Nur schwächer und ausdrücklich: --allow-without-secretmem. Siehe docs/en/user/INSTALL.md \
         / secret memory could not be locked ({en}; passphrases need 256 MiB, profile hardened 1 GiB, plus up to 4.5 MiB of memfd_secret per operation). Fix: raise the memlock limit – limits.d file and log in again, systemd LimitMEMLOCK=, Docker --ulimit memlock=. If the limit is too small for passphrases only: sudo setcap cap_ipc_lock+p \"$(command -v pqkeep)\" (the Debian package does this itself). Weaker and only explicitly: --allow-without-secretmem. See docs/en/user/INSTALL.md"
    )
}

#[cfg(test)]
#[path = "memlock_hint_tests.rs"]
mod memlock_hint_tests;
