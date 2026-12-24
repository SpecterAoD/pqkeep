//! DE: secretmem-Kontingent (#480): ein zu kleines `RLIMIT_MEMLOCK` oder ein von anderen Bereichen belegtes
//! Kontingent ergibt einen Fehler, keinen Absturz (SIGBUS). Läuft je Fall in einem Kindprozess mit herabgesetztem
//! Limit (Herabsetzen darf jeder Prozess; angehoben wird nie).
//! EN: secretmem quota (#480): a too small `RLIMIT_MEMLOCK` or a quota taken by other regions gives an error,
//! not a crash (SIGBUS). Each case runs in a child process with a lowered limit.
#![allow(clippy::unwrap_used)]

use std::process::Command;
use std::time::{Duration, Instant};

const CHILD: &str = "SECRETRUN_480_QUOTA_CHILD";
const MIB: usize = 1024 * 1024;

fn lower_limits(memlock: usize) {
    let lock = libc::rlimit {
        rlim_cur: memlock as libc::rlim_t,
        rlim_max: libc::RLIM_INFINITY,
    };
    let core = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: Gültige Strukturen; nur Absenken der eigenen Grenzen in diesem Kindprozess.
    unsafe {
        assert_eq!(libc::setrlimit(libc::RLIMIT_CORE, &raw const core), 0);
        let mut current = std::mem::zeroed::<libc::rlimit>();
        assert_eq!(libc::getrlimit(libc::RLIMIT_MEMLOCK, &raw mut current), 0);
        let lowered = libc::rlimit {
            rlim_max: current.rlim_max,
            ..lock
        };
        assert_eq!(libc::setrlimit(libc::RLIMIT_MEMLOCK, &raw const lowered), 0);
    }
}

/// DE/EN: Kontingent gerade von anderen Prozessen desselben Benutzers belegt / quota currently taken by others.
const BUSY: i32 = 75;

/// DE: Führt `case` in einem Kindprozess aus; das Kind meldet über den Exit-Code, ob das Ergebnis stimmt. Das
/// Kontingent zählt je Benutzer: Belegen es andere Prozesse ([`BUSY`]), wird bis zur Frist wiederholt, dann
/// schlägt der Test fehl. Eigene Fälle laufen nacheinander.
/// EN: Runs `case` in a child; the child reports through its exit code whether the result is right. The quota is
/// per user: if other processes hold it ([`BUSY`]) the case is retried until the deadline, then the test fails.
/// Own cases run one after another.
fn in_child(name: &str, case: fn() -> bool) -> Option<i32> {
    static ONE_AT_A_TIME: std::sync::Mutex<()> = std::sync::Mutex::new(());
    if std::env::var_os(CHILD).is_some_and(|v| v == name) {
        std::process::exit(i32::from(!case()));
    }
    let _turn = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        let child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                &format!("secretmem_linux::tests::{name}"),
                "--test-threads=1",
            ])
            .env(CHILD, name)
            .output()
            .unwrap();
        assert!(String::from_utf8_lossy(&child.stdout).contains("running 1 test"));
        if child.status.code() != Some(BUSY) || Instant::now() >= deadline {
            return child.status.code();
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// DE/EN: Bereich, der ins Limit passt; sonst ist das Kontingent fremdbelegt / a region that fits, else busy.
fn take(len: usize) -> *mut u8 {
    super::map(len, None).unwrap_or_else(|_| std::process::exit(BUSY))
}

fn fits(len: usize) -> bool {
    super::unmap(take(len), len);
    true
}

fn refused(len: usize) -> bool {
    match super::map(len, None) {
        Ok(base) => {
            super::unmap(base, len);
            false
        }
        Err(error) => error.kind() == std::io::ErrorKind::OutOfMemory,
    }
}

#[test]
fn a_region_larger_than_the_limit_is_refused_without_a_crash() {
    let code = in_child(
        "a_region_larger_than_the_limit_is_refused_without_a_crash",
        || {
            lower_limits(8 * MIB);
            refused(16 * MIB) && fits(4 * MIB)
        },
    );
    assert_eq!(code, Some(0), "crash (None) or region accepted (1)");
}

#[test]
fn a_quota_taken_by_other_regions_is_refused_without_a_crash() {
    let code = in_child(
        "a_quota_taken_by_other_regions_is_refused_without_a_crash",
        || {
            lower_limits(8 * MIB);
            let held = take(6 * MIB);
            let result = refused(4 * MIB);
            super::unmap(held, 6 * MIB);
            result && fits(4 * MIB)
        },
    );
    assert_eq!(code, Some(0), "crash (None) or region accepted (1)");
}

/// DE: Blockiert der Aufrufer SIGBUS, ergibt ein belegtes Kontingent trotzdem einen Fehler; seine Signalmaske und
/// sein SIGBUS-Handler bleiben unverändert (Codex #502).
/// EN: If the caller blocks SIGBUS, a taken quota still gives an error; its signal mask and SIGBUS handler stay
/// unchanged (Codex #502).
#[test]
fn a_taken_quota_is_refused_while_the_caller_blocks_sigbus() {
    fn sigbus_state() -> (bool, usize) {
        // SAFETY: Nur Abfragen in eigene, gültige Strukturen.
        unsafe {
            let mut mask = std::mem::zeroed::<libc::sigset_t>();
            let mut action = std::mem::zeroed::<libc::sigaction>();
            let how = libc::SIG_BLOCK;
            assert_eq!(
                libc::pthread_sigmask(how, std::ptr::null(), &raw mut mask),
                0
            );
            assert_eq!(
                libc::sigaction(libc::SIGBUS, std::ptr::null(), &raw mut action),
                0
            );
            (
                libc::sigismember(&raw const mask, libc::SIGBUS) == 1,
                action.sa_sigaction,
            )
        }
    }
    let code = in_child(
        "a_taken_quota_is_refused_while_the_caller_blocks_sigbus",
        || {
            lower_limits(8 * MIB);
            let held = take(6 * MIB);
            // SAFETY: Eigene, gültige Signalmenge; betrifft nur diesen Thread des Kindprozesses.
            unsafe {
                let mut set = std::mem::zeroed::<libc::sigset_t>();
                libc::sigemptyset(&raw mut set);
                libc::sigaddset(&raw mut set, libc::SIGBUS);
                let how = libc::SIG_BLOCK;
                assert_eq!(
                    libc::pthread_sigmask(how, &raw const set, std::ptr::null_mut()),
                    0
                );
            }
            let before = sigbus_state();
            assert!(before.0, "positive control: SIGBUS is blocked");
            let result = refused(4 * MIB) && sigbus_state() == before;
            super::unmap(held, 6 * MIB);
            // DE/EN: Die Probe hinterlässt keine Maske im Speicher / the probe leaves no mask in the memory.
            let base = take(4 * MIB);
            // SAFETY: Eigene Abbildung von 4 MiB, bis `unmap` gültig.
            let zero = unsafe { std::slice::from_raw_parts(base, 4 * MIB) }
                .iter()
                .all(|b| *b == 0);
            super::unmap(base, 4 * MIB);
            result && zero
        },
    );
    assert_eq!(code, Some(0), "crash (None) or wrong result (1)");
}

/// DE/EN: Liest das erste Byte über `/proc/self/mem` / reads the first byte through `/proc/self/mem`.
fn readable(base: *mut u8) -> bool {
    use std::os::unix::fs::FileExt;
    let mem = std::fs::File::open("/proc/self/mem").unwrap();
    mem.read_at(&mut [0u8; 1], base.addr() as u64).is_ok()
}

/// DE/EN: `VmFlags` der Abbildung aus smaps / `VmFlags` of the mapping from smaps.
fn vm_flags(base: *mut u8) -> String {
    let smaps = std::fs::read_to_string("/proc/self/smaps").unwrap();
    let start = format!("{:x}-", base.addr());
    smaps
        .lines()
        .skip_while(|line| !line.starts_with(&start))
        .find(|line| line.starts_with("VmFlags:"))
        .unwrap()
        .to_owned()
}

/// DE: Der Rückfall greift nur nach ausdrücklicher Erlaubnis und nur, wenn secretmem scheitert; der Ersatz ist
/// gesperrt (`lo`), nicht in Dumps (`dd`) und nicht in Kindprozessen (`dc`).
/// EN: The fallback applies only after explicit permission and only when secretmem fails; the replacement is
/// locked (`lo`), excluded from dumps (`dd`) and absent in children (`dc`).
#[test]
fn the_locked_fallback_needs_explicit_permission() {
    let code = in_child("the_locked_fallback_needs_explicit_permission", || {
        lower_limits(8 * MIB);
        let held = take(6 * MIB);
        assert!(refused(4 * MIB), "default must refuse");
        super::allow_without_secretmem(true);
        // DE/EN: Passt secretmem, bleibt es dabei (sonst fremdbelegt) / secretmem stays preferred when it fits.
        let small = take(MIB);
        if readable(small) {
            std::process::exit(BUSY);
        }
        super::unmap(small, MIB);
        let base = super::map(4 * MIB, None).unwrap();
        assert!(readable(base), "positive control: ordinary memory");
        let flags = vm_flags(base);
        for flag in [" lo", " dd", " dc"] {
            assert!(flags.contains(flag), "{flag} missing: {flags}");
        }
        super::unmap(base, 4 * MIB);
        super::allow_without_secretmem(false);
        let result = refused(4 * MIB);
        super::unmap(held, 6 * MIB);
        result
    });
    assert_eq!(code, Some(0));
}

/// DE: Auch der Rückfall sperrt oder scheitert: über dem Limit gibt es keinen ungesperrten Speicher.
/// EN: The fallback locks or fails too: beyond the limit there is no unlocked memory.
#[test]
fn the_fallback_never_returns_unlocked_memory() {
    let code = in_child("the_fallback_never_returns_unlocked_memory", || {
        lower_limits(8 * MIB);
        super::allow_without_secretmem(true);
        // DE/EN: Mit CAP_IPC_LOCK (root) gelingt es, dann aber gesperrt / succeeds with the capability, but locked.
        let beyond = match super::map(16 * MIB, None) {
            Ok(base) => {
                let locked = vm_flags(base).contains(" lo");
                super::unmap(base, 16 * MIB);
                locked
            }
            Err(error) => error.kind() == std::io::ErrorKind::OutOfMemory,
        };
        fits(4 * MIB) && beyond
    });
    assert_eq!(code, Some(0));
}

/// DE: Mit fester Adresse ersetzt der Rückfall genau die Reservierung (Geheimstack).
/// EN: With a fixed address the fallback replaces exactly the reservation (secret stack).
#[test]
fn the_fallback_keeps_the_reserved_address() {
    let code = in_child("the_fallback_keeps_the_reserved_address", || {
        lower_limits(8 * MIB);
        let held = take(6 * MIB);
        super::allow_without_secretmem(true);
        let reserved = super::map(4 * MIB, None).unwrap();
        let again = super::map(4 * MIB, Some(reserved)).unwrap();
        let result = again == reserved && vm_flags(again).contains(" lo");
        super::unmap(again, 4 * MIB);
        super::unmap(held, 6 * MIB);
        result
    });
    assert_eq!(code, Some(0));
}

/// DE: Ein im Rückfall angelegter Geheimstack wird nach dem Entzug der Erlaubnis nicht aus dem Pool weiterbenutzt;
/// solange sie gilt, schon (Positivkontrolle).
/// EN: A secret stack created in fallback mode is not reused from the pool once the permission is withdrawn; while
/// it holds, it is (positive control).
#[test]
fn a_pooled_fallback_stack_is_not_reused_without_permission() {
    let code = in_child(
        "a_pooled_fallback_stack_is_not_reused_without_permission",
        || {
            use crate::secret_stack::{SecretStackError, run, run_probed};
            lower_limits(8 * MIB);
            let held = take(6 * MIB);
            super::allow_without_secretmem(true);
            let on_ordinary_memory = || readable(std::ptr::from_mut(&mut 0u8));
            assert!(run(4096, on_ordinary_memory).unwrap(), "not the fallback");
            let ((), probe) = run_probed(4096, || ()).unwrap();
            assert!(!probe.fresh, "positive control: pooled while permitted");
            super::allow_without_secretmem(false);
            let refused = matches!(run(4096, || ()), Err(SecretStackError::Lock(_)));
            super::unmap(held, 6 * MIB);
            refused
        },
    );
    assert_eq!(code, Some(0));
}

/// DE: Die Limitprüfung selbst greift, bevor die Probe Kontingent belegt; genau am Limit passt es noch.
/// EN: The limit check itself applies before the probe takes quota; exactly at the limit it still fits.
#[test]
fn the_limit_check_refuses_before_any_quota_is_taken() {
    let code = in_child("the_limit_check_refuses_before_any_quota_is_taken", || {
        lower_limits(8 * MIB);
        super::within_limit(8 * MIB).is_ok()
            && super::within_limit(8 * MIB + 1)
                .is_err_and(|error| error.kind() == std::io::ErrorKind::OutOfMemory)
    });
    assert_eq!(code, Some(0));
}

/// DE: Scheitert `memfd_secret`, wird dessen Ursache gemeldet (hier: keine freien Deskriptoren); Deskriptor 0
/// (geschlossene Standardeingabe) ist gültig.
/// EN: If `memfd_secret` fails, its cause is reported (here: no free descriptors); descriptor 0 (closed standard
/// input) is valid.
#[test]
fn a_failed_descriptor_is_reported_and_descriptor_zero_works() {
    let code = in_child(
        "a_failed_descriptor_is_reported_and_descriptor_zero_works",
        || {
            lower_limits(8 * MIB);
            // SAFETY: Schließt nur die Standardeingabe dieses Kindprozesses.
            assert_eq!(unsafe { libc::close(0) }, 0);
            match super::map_secret(MIB, None) {
                Ok(base) => super::unmap(base, MIB),
                Err(error) if error.kind() == std::io::ErrorKind::OutOfMemory => {
                    std::process::exit(BUSY)
                }
                Err(_) => return false,
            }
            // SAFETY: Fragt nur ab, ob Deskriptor 0 wieder frei ist.
            assert_eq!(unsafe { libc::fcntl(0, libc::F_GETFD) }, -1, "leaked");
            let none = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            // SAFETY: Gültige Struktur; senkt nur die Grenze dieses Kindprozesses.
            let lowered = unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raw const none) };
            assert_eq!(lowered, 0);
            super::map_secret(MIB, None)
                .is_err_and(|error| error.raw_os_error() == Some(libc::EMFILE))
        },
    );
    assert_eq!(code, Some(0));
}
