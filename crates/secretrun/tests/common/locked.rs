//! Lock checks against the kernel, shared by the tests of all crates. No secret or address output.
#![allow(dead_code, clippy::unwrap_used, clippy::missing_panics_doc)]

/// Does the kernel mark the mapping at `address` as locked? Reads line by line: the caller may run in a small heap region.
pub fn is_locked(address: usize) -> bool {
    use std::io::BufRead;
    let mut maps = std::io::BufReader::new(std::fs::File::open("/proc/self/smaps").unwrap());
    let mut line = String::new();
    let mut selected = false;
    while maps.read_line(&mut line).unwrap() > 0 {
        if let Some(flags) = line.strip_prefix("VmFlags:") {
            if selected {
                return flags.split_whitespace().any(|flag| flag == "lo");
            }
        } else if let Some(range) = line.split_whitespace().next()
            && let Some((first, last)) = range.split_once('-')
            && let (Ok(first), Ok(last)) = (
                usize::from_str_radix(first, 16),
                usize::from_str_radix(last, 16),
            )
        {
            selected = first <= address && address < last;
        }
        line.clear();
    }
    false
}

/// Asserts that the first and last byte of `value` lie in locked pages; an empty value has none.
pub fn locked<T: ?Sized>(value: &T) {
    let len = size_of_val(value);
    if len == 0 {
        return;
    }
    let base = std::ptr::from_ref(value).addr();
    assert!(is_locked(base) && is_locked(base + len - 1));
}

/// Memory of the process locked with `mlock` in KiB (`VmLck`); `memfd_secret` does not count here.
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
