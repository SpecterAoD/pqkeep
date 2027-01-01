//! `run` in memory that the search can read. `memfd_secret` stays hidden from it, so only these cases also fail if the
//! library does not wipe.

use secretrun::{Input, Limits, Returned, run};

/// The kinds of memory that `run` uses on this system.
#[cfg(target_os = "linux")]
pub const KINDS: &[&str] = &["secretmem", "mlock"];
#[cfg(windows)]
pub const KINDS: &[&str] = &["mlock"];

/// `run` with permitted `mlock` memory and nothing else.
#[cfg(target_os = "linux")]
pub fn run_in_mlock_memory<I: Input, R: Returned>(limits: Limits, input: I, f: fn(I) -> R) -> R {
    use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
    let files = getrlimit(Resource::Nofile);
    // Without a free descriptor there is no `memfd_secret`.
    let none = Rlimit {
        current: Some(0),
        maximum: files.maximum,
    };
    setrlimit(Resource::Nofile, none).unwrap();
    let outcome = run(limits.allow_mlock(true), input, f);
    setrlimit(Resource::Nofile, files).unwrap();
    let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
    assert!(!maps.contains("secretmem"), "control: readable memory");
    outcome.unwrap()
}

/// Windows has no other kind.
#[cfg(windows)]
pub fn run_in_mlock_memory<I: Input, R: Returned>(limits: Limits, input: I, f: fn(I) -> R) -> R {
    run(limits.allow_mlock(true), input, f).unwrap()
}
