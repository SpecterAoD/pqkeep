//! Lock checks against the kernel, shared by the tests of all crates. No secret or address output.
#![allow(dead_code, clippy::unwrap_used, clippy::missing_panics_doc)]

/// Does `address` lie in `memfd_secret` memory (never swapped, unreadable from outside)? Permitted `mlock` memory does not
/// count. Reads line by line: the caller may run in a small heap region.
#[cfg(target_os = "linux")]
pub fn is_locked(address: usize) -> bool {
    use std::io::BufRead;
    let mut maps = std::io::BufReader::new(std::fs::File::open("/proc/self/maps").unwrap());
    let mut line = String::new();
    while maps.read_line(&mut line).unwrap() > 0 {
        if let Some((first, last)) = line.split_whitespace().next().unwrap().split_once('-')
            && let (Ok(first), Ok(last)) = (
                usize::from_str_radix(first, 16),
                usize::from_str_radix(last, 16),
            )
            && first <= address
            && address < last
        {
            return line
                .split_whitespace()
                .nth(5)
                .is_some_and(|name| name.starts_with("/secretmem"));
        }
        line.clear();
    }
    false
}

/// Is the page of `address` locked (`VirtualLock`)? The answer comes from the system.
#[cfg(windows)]
pub fn is_locked(address: usize) -> bool {
    use windows_sys::Win32::System::ProcessStatus::{
        PSAPI_WORKING_SET_EX_INFORMATION, QueryWorkingSetEx,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcess;
    const VALID: usize = 1;
    const LOCKED: usize = 1 << 22;
    let mut page = PSAPI_WORKING_SET_EX_INFORMATION {
        VirtualAddress: std::ptr::without_provenance_mut(address),
        ..Default::default()
    };
    let size = u32::try_from(size_of_val(&page)).unwrap();
    // SAFETY: Handle of this process, valid pointer to our own structure and its size.
    let done = unsafe { QueryWorkingSetEx(GetCurrentProcess(), (&raw mut page).cast(), size) };
    assert_ne!(done, 0);
    // SAFETY: Every bit pattern of the union is a valid number.
    let flags = unsafe { page.VirtualAttributes.Flags };
    flags & (VALID | LOCKED) == VALID | LOCKED
}

/// Asserts that the first and last byte of `value` lie in secret memory (Linux: `memfd_secret`, Windows: locked); an empty value has none.
pub fn locked<T: ?Sized>(value: &T) {
    let len = size_of_val(value);
    if len == 0 {
        return;
    }
    let base = std::ptr::from_ref(value).addr();
    assert!(is_locked(base) && is_locked(base + len - 1));
}

/// Memory of the process locked with `mlock` in KiB (`VmLck`); `memfd_secret` does not count here.
#[cfg(target_os = "linux")]
pub fn locked_kib() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    status
        .lines()
        .find_map(|line| line.strip_prefix("VmLck:"))
        .and_then(|value| value.trim().trim_end_matches("kB").trim().parse().ok())
        .unwrap()
}

/// Runs the ignored test `name` alone in a child process with `marker` set: limits and exact totals need a process
/// without other tests.
pub fn isolated_test(name: &str, marker: &str) {
    use std::time::{Duration, Instant};
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", name, "--ignored", "--test-threads=1"])
        .env(marker, "1")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            assert!(status.success());
            let output = child.wait_with_output().unwrap();
            assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
            break;
        }
        let timed_out = Instant::now() >= deadline;
        if timed_out {
            child.kill().unwrap();
            child.wait().unwrap();
        }
        assert!(!timed_out);
        std::thread::sleep(Duration::from_millis(10));
    }
}
