//! Process and memory hardening (specification 3.1/5b), without own `unsafe` code: core dump
//! suppression and locking of memory pages holding secrets (via `region`). Secret locks are mandatory;
//! separate process hardening reports its limits. CLI startup calls [`harden_process`]; library
//! embedders explicitly choose their own host policy.

pub mod sandbox;

pub use secretrun::{allow_without_secretmem, memlock};

/// DE: Ergebnis der Prozesshärtung. EN: Result of process hardening.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HardeningReport {
    /// DE: Core-Dump-Größe auf 0 gesetzt. EN: Core dump size set to 0.
    pub core_dumps_disabled: bool,
    /// Process not dumpable: no ptrace/memory reads by the same user (`PR_SET_DUMPABLE`).
    pub not_dumpable: bool,
}

impl HardeningReport {
    /// Core dump and dumpability protection confirmed.
    #[must_use]
    pub fn complete(&self) -> bool {
        self.core_dumps_disabled && self.not_dumpable
    }
}

/// Disables core dumps for this process. Repeated calls are harmless; invoke during startup before
/// other host policy changes. Direct library calls do not harden implicitly.
#[must_use]
pub fn harden_process() -> HardeningReport {
    platform::harden()
}

/// DE: Liest aktuelle Prozessfähigkeiten ohne Änderung der Host-Policy.
/// Unbekannte/fehlgeschlagene Abfragen liefern keine bestätigte Fähigkeit.
/// Kein vollständiger Schutz gegen privilegierten Zugriff oder externe Dumps.
/// EN: Read current process capabilities without changing host policy.
/// Unknown/failed queries never confirm a capability. This is not complete
/// protection against privileged access or external dumps.
#[must_use]
pub fn observe_process() -> HardeningReport {
    platform::observe()
}

mod platform {
    use rustix::process::{
        DumpableBehavior, Resource, Rlimit, dumpable_behavior, set_dumpable_behavior, setrlimit,
    };

    use super::HardeningReport;

    pub(super) fn harden() -> HardeningReport {
        raise_lock_capability();
        let zero = Rlimit {
            current: Some(0),
            maximum: Some(0),
        };
        let core_set = setrlimit(Resource::Core, zero).is_ok();
        let dumpable_set = set_dumpable_behavior(DumpableBehavior::NotDumpable).is_ok();
        let actual = observe();
        HardeningReport {
            core_dumps_disabled: core_set && actual.core_dumps_disabled,
            not_dumpable: dumpable_set && actual.not_dumpable,
        }
    }

    pub(super) fn observe() -> HardeningReport {
        HardeningReport {
            // Not `rustix::process::getrlimit`: it assumes the query cannot fail (seccomp can refuse it).
            core_dumps_disabled: matches!(
                nix::sys::resource::getrlimit(nix::sys::resource::Resource::RLIMIT_CORE),
                Ok((0, 0))
            ),
            not_dumpable: matches!(dumpable_behavior(), Ok(DumpableBehavior::NotDumpable)),
        }
    }

    /// DE: Das Debian-Paket gibt `CAP_IPC_LOCK` nur als „permitted“ (#325): so startet das
    /// Programm auch dort, wo die Fähigkeit fehlt (Container), statt mit `EPERM` abzubrechen. Hier
    /// wird sie – falls erlaubt – für diesen Thread wirksam gemacht, vor allen weiteren Threads.
    /// Nichts sonst ändert sich; ohne sie gilt `RLIMIT_MEMLOCK` wie bisher.
    /// EN: The Debian package grants `CAP_IPC_LOCK` as "permitted" only (#325) so the program also
    /// starts where the capability is missing (containers) instead of failing with `EPERM`. Here it
    /// is made effective for this thread – if permitted – before any further threads. Nothing else
    /// changes; without it `RLIMIT_MEMLOCK` applies as before.
    fn raise_lock_capability() {
        use rustix::thread::{CapabilitySet, capabilities, set_capabilities};
        if let Ok(mut sets) = capabilities(None)
            && sets.permitted.contains(CapabilitySet::IPC_LOCK)
            && !sets.effective.contains(CapabilitySet::IPC_LOCK)
        {
            sets.effective |= CapabilitySet::IPC_LOCK;
            let _ = set_capabilities(None, sets);
        }
    }
}
