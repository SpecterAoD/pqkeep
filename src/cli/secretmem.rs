//! DE: `--allow-without-secretmem` (#480): schwächerer Geheimspeicher nur nach ausdrücklicher Wahl, mit Warnung.
//! EN: `--allow-without-secretmem` (#480): weaker secret memory only by explicit choice, with a warning.

use pqkeep::hardening::memlock;
use pqkeep::security::Lang;

/// DE: Hilfetext der Option. EN: Help text of the option.
pub fn arg_help(lang: Lang) -> &'static str {
    if lang == Lang::De {
        "Falls memfd_secret fehlt oder sein Kontingent nicht reicht: mit nur gesperrtem Speicher (mlock) weiterarbeiten – schwächerer Schutz (siehe Warnung)"
    } else {
        "If memfd_secret is missing or its quota is insufficient: continue with merely locked memory (mlock) – weaker protection (see warning)"
    }
}

fn warning(lang: Lang) -> &'static str {
    if lang == Lang::De {
        "WARNUNG: --allow-without-secretmem erlaubt schwächeren Speicherschutz. Reicht memfd_secret nicht aus, liegen Geheimnisse in nur gesperrtem Speicher (mlock): nicht ausgelagert und nicht in Speicherabzügen des Prozesses, aber für root und über Lesefehler im Kernel erreichbar. Besser das memlock-Limit anheben (docs/en/user/INSTALL.md)."
    } else {
        "WARNING: --allow-without-secretmem permits weaker memory protection. If memfd_secret is insufficient, secrets are kept in merely locked memory (mlock): not swapped and not in dumps of the process, but reachable for root and through kernel read bugs. Better raise the memlock limit (docs/en/user/INSTALL.md)."
    }
}

/// DE: Übernimmt die Option vor jeder Verarbeitung von Geheimnissen. EN: Applies the option before any secret is handled.
pub fn configure(allow: bool, lang: Lang) {
    if allow {
        eprintln!("{}", warning(lang));
    }
    memlock::allow_without_secretmem(allow);
}
