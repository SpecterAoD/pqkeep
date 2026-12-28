//! Test-only readers: refusal is different from a partial or incorrect measurement.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use secretrun::{Limits, Public, SecretBytes, run};
use std::io;
use std::os::unix::fs::FileExt;

pub(super) struct Observation {
    bytes: SecretBytes,
    count: usize,
    errno: Option<i32>,
}

fn observed(
    mut bytes: SecretBytes,
    read: impl FnOnce(&mut [u8]) -> io::Result<usize>,
) -> Observation {
    let (count, errno) = match read(bytes.expose_mut()) {
        Ok(count) => (count, None),
        Err(error) => (
            0,
            Some(error.raw_os_error().expect("reader must preserve OS errno")),
        ),
    };
    Observation {
        bytes,
        count,
        errno,
    }
}

pub(super) fn proc_mem(pid: i32, address: usize) -> Observation {
    let mem = std::fs::File::open(format!("/proc/{pid}/mem")).expect("open child memory");
    observed(SecretBytes::zeroed(32).unwrap(), |out| {
        mem.read_at(out, address as u64)
    })
}

pub(super) fn process_vm(pid: i32, address: usize) -> Observation {
    observed(SecretBytes::zeroed(32).unwrap(), |out| {
        let local = libc::iovec {
            iov_base: out.as_mut_ptr().cast(),
            iov_len: out.len(),
        };
        let remote = libc::iovec {
            iov_base: address as *mut _,
            iov_len: out.len(),
        };
        // SAFETY: local describes owned locked storage; the kernel validates the remote range.
        let count =
            unsafe { libc::process_vm_readv(pid, &raw const local, 1, &raw const remote, 1, 0) };
        if count < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(usize::try_from(count).unwrap())
        }
    })
}

struct Attached(i32);

impl Attached {
    fn detach(&mut self) {
        let none = std::ptr::null_mut::<libc::c_void>();
        // SAFETY: this guard owns attachment to its live child.
        let detached = unsafe { libc::ptrace(libc::PTRACE_DETACH, self.0, none, none) };
        assert_eq!(detached, 0);
        self.0 = 0;
    }
}

impl Drop for Attached {
    fn drop(&mut self) {
        if self.0 != 0 {
            let none = std::ptr::null_mut::<libc::c_void>();
            // SAFETY: best-effort detach on a failing measurement, before Holder reaps the child.
            let _ = unsafe { libc::ptrace(libc::PTRACE_DETACH, self.0, none, none) };
        }
    }
}

pub(super) fn ptrace(pid: i32, address: usize) -> Observation {
    let none = std::ptr::null_mut::<libc::c_void>();
    let mut status = 0;
    // SAFETY: pid is our authorized live child.
    let attached_status = unsafe { libc::ptrace(libc::PTRACE_ATTACH, pid, none, none) };
    assert_eq!(attached_status, 0);
    let mut attached = Attached(pid);
    // SAFETY: status is writable and pid is our attached child.
    assert_eq!(unsafe { libc::waitpid(pid, &raw mut status, 0) }, pid);
    assert!(libc::WIFSTOPPED(status), "tracee did not stop");
    // A ptrace word is returned in a CPU register; any compiler spill belongs on a locked stack.
    let mut bytes = SecretBytes::zeroed(8).unwrap();
    let Public((count, errno)) = run(
        Limits::kib(128, 128),
        (&mut bytes, Public((pid, address))),
        |(bytes, Public((pid, address)))| {
            let out = bytes.expose_mut();
            // SAFETY: authorized stopped child; errno is thread-local and output is locked/owned.
            unsafe {
                *libc::__errno_location() = 0;
                let word = libc::ptrace(
                    libc::PTRACE_PEEKDATA,
                    pid,
                    address as *mut libc::c_void,
                    std::ptr::null_mut::<libc::c_void>(),
                );
                let errno = *libc::__errno_location();
                if errno != 0 {
                    return Public((0, Some(errno)));
                }
                std::ptr::copy_nonoverlapping(
                    (&raw const word).cast::<u8>(),
                    out.as_mut_ptr(),
                    out.len(),
                );
                Public((out.len(), None))
            }
        },
    )
    .expect("locked ptrace measurement");
    attached.detach();
    Observation {
        bytes,
        count,
        errno,
    }
}

pub(super) fn validate(
    read: &Observation,
    inverted: &[u8],
    accessible: bool,
    denied: i32,
) -> Result<(), String> {
    if read.bytes.len() != inverted.len() {
        return Err("reader buffer width does not match expected width".into());
    }
    if accessible {
        if read.errno.is_some() || read.count != inverted.len() {
            return Err(format!(
                "control read incomplete: count={} errno={:?}",
                read.count, read.errno
            ));
        }
        let Public(matches) = run(
            Limits::kib(128, 128),
            (&read.bytes, Public(inverted)),
            |(bytes, Public(inverted))| {
                Public(
                    bytes
                        .expose()
                        .iter()
                        .zip(inverted)
                        .all(|(byte, expected)| !byte == *expected),
                )
            },
        )
        .expect("locked control validation");
        if !matches {
            return Err("control returned incorrect bytes".into());
        }
    } else if read.count != 0 || read.errno != Some(denied) {
        return Err(format!(
            "unexpected protected read: count={} errno={:?}",
            read.count, read.errno
        ));
    }
    Ok(())
}

#[test]
fn unexpected_failures_and_partial_reads_are_measurement_errors() {
    let inverted = [0xff; 8]; // Inverse of the zeroed locked fixture, no real secret.
    for (count, errno) in [
        (0, None),
        (3, None),
        (0, Some(libc::EPERM)),
        (3, Some(libc::EIO)),
    ] {
        let read = Observation {
            bytes: SecretBytes::zeroed(8).unwrap(),
            count,
            errno,
        };
        assert!(validate(&read, &inverted, false, libc::EIO).is_err());
        assert!(validate(&read, &inverted, true, libc::EIO).is_err());
    }
    let denied = Observation {
        bytes: SecretBytes::zeroed(8).unwrap(),
        count: 0,
        errno: Some(libc::EIO),
    };
    assert!(validate(&denied, &inverted, false, libc::EIO).is_ok());
    assert!(validate(&denied, &inverted, true, libc::EIO).is_err());
    let complete = Observation {
        bytes: SecretBytes::zeroed(8).unwrap(),
        count: 8,
        errno: None,
    };
    assert!(validate(&complete, &inverted, true, libc::EIO).is_ok());
    assert!(validate(&complete, &inverted, false, libc::EIO).is_err());
    assert!(validate(&complete, &[0; 8], true, libc::EIO).is_err());
}

#[test]
fn malformed_buffer_width_and_counts_cannot_pass_validation() {
    let inverted = [0xff; 8];
    let short = Observation {
        bytes: SecretBytes::zeroed(4).unwrap(),
        count: 8,
        errno: None,
    };
    assert!(validate(&short, &inverted, true, libc::EIO).is_err());
    assert!(validate(&short, &inverted, false, libc::EIO).is_err());
    let over_count = Observation {
        bytes: SecretBytes::zeroed(8).unwrap(),
        count: 9,
        errno: None,
    };
    assert!(validate(&over_count, &inverted, true, libc::EIO).is_err());
    assert!(validate(&over_count, &inverted, false, libc::EIO).is_err());
}
