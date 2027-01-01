//! A crash in the middle of [`run`]: the core dump written by the kernel must not contain the stack, the heap
//! region and a buffer.
//! Every case crashes its own process. Only memory is searched; registers are not covered by the promise.
#![cfg(target_os = "linux")]
// Tests may use unwrap/expect.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::cast_possible_truncation,
    clippy::panic
)]

use aes_gcm::aead::{AeadInOut, KeyInit};
use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
use secretrun::{Limits, SecretAlloc, SecretBytes, run};
use std::hint::black_box;
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

#[global_allocator]
static ALLOCATOR: SecretAlloc = SecretAlloc::system();

const CHILD: &str = "SECRETRUN_CORE_CHILD";
/// Set in CI: a dump that cannot be obtained is a failure there.
const REQUIRED: &str = "SECRETRUN_CORE_REQUIRED";
const LIMITS: Limits = Limits::kib(512, 4096);

// `black_box` keeps the patterns out of the program file, which is part of the dump.
fn key_byte(i: usize) -> u8 {
    black_box(0xC3) ^ (i as u8).wrapping_mul(13)
}

fn text_byte(i: usize) -> u8 {
    black_box(0x3A) ^ (i as u8).wrapping_mul(29)
}

fn buffer_byte(i: usize) -> u8 {
    black_box(0x6D) ^ (i as u8).wrapping_mul(53)
}

fn marker_byte(i: usize) -> u8 {
    black_box(0x95) ^ (i as u8).wrapping_mul(41)
}

/// Encrypts with a key that exists only in here, and crashes while key, key schedule and plaintext are alive.
#[inline(never)]
fn seal_and_crash() {
    let key: [u8; 32] = std::array::from_fn(key_byte);
    let text: Vec<u8> = (0..128).map(text_byte).collect();
    let mut message = text.clone();
    let cipher = aes_gcm::Aes256Gcm::new(black_box(&key).into());
    let sealed = cipher.encrypt_in_place(&[0u8; 12].into(), b"aad", &mut message);
    black_box((&key, &text, &cipher, &message, sealed.is_ok()));
    std::process::abort();
}

fn filled(mut buffer: SecretBytes) -> SecretBytes {
    for (i, byte) in buffer.expose_mut().iter_mut().enumerate() {
        *byte = buffer_byte(i);
    }
    buffer
}

fn crash(mode: &str) {
    let maximum = getrlimit(Resource::Core).maximum;
    let core = Rlimit {
        current: maximum,
        maximum,
    };
    setrlimit(Resource::Core, core).unwrap();
    // Dump every kind of mapping, not only the default selection.
    std::fs::write("/proc/self/coredump_filter", "0x7f").unwrap();
    // Control in every dump: ordinary memory is in it.
    let marker: Vec<u8> = (0..64).map(marker_byte).collect();
    black_box(marker.leak());
    match mode {
        "direct" => {
            let ordinary: Vec<u8> = (0..64).map(buffer_byte).collect();
            black_box(ordinary.leak());
            seal_and_crash();
        }
        "secretmem" => {
            let _buffer = filled(SecretBytes::zeroed(64).unwrap());
            run(LIMITS, (), |()| seal_and_crash()).unwrap();
        }
        _ => {
            // Without a free descriptor there is no `memfd_secret`, so the permitted `mlock` memory is used.
            let mut files = getrlimit(Resource::Nofile);
            files.current = Some(0);
            setrlimit(Resource::Nofile, files).unwrap();
            assert!(
                run(LIMITS, (), |()| ()).is_err(),
                "memfd_secret still works"
            );
            let _buffer = filled(SecretBytes::zeroed_allow_mlock(64, true).unwrap());
            run(LIMITS.allow_mlock(true), (), |()| seal_and_crash()).unwrap();
        }
    }
}

/// Core dump of the crashed process `pid`, or why there is none.
fn core_of(pid: u32, dir: &Path) -> Result<Vec<u8>, String> {
    let pattern = std::fs::read_to_string("/proc/sys/kernel/core_pattern").unwrap();
    let file = dir.join("core");
    if pattern.contains("systemd-coredump") {
        for _ in 0..60 {
            let saved = Command::new("coredumpctl")
                .args(["dump", &pid.to_string(), "-o"])
                .arg(&file)
                .output();
            if saved.is_ok_and(|out| out.status.success()) {
                break;
            }
            std::thread::sleep(Duration::from_millis(500));
        }
    } else if pattern.trim() != "core" {
        return Err(format!("core_pattern is {}", pattern.trim()));
    }
    // `core_uses_pid` appends the process number.
    let with_pid = dir.join(format!("core.{pid}"));
    std::fs::read(if with_pid.exists() { with_pid } else { file }).map_err(|e| e.to_string())
}

fn number(bytes: &[u8], at: usize, len: usize) -> usize {
    bytes[at..at + len]
        .iter()
        .rev()
        .fold(0, |sum, &byte| sum << 8 | usize::from(byte))
}

/// Memory segments (`PT_LOAD`) of a 64-bit little-endian core file; a truncated file is an error.
fn memory(core: &[u8]) -> Vec<&[u8]> {
    assert_eq!(&core[..6], b"\x7fELF\x02\x01");
    assert_eq!(number(core, 16, 2), 4, "not a core file");
    let (table, size, count) = (
        number(core, 32, 8),
        number(core, 54, 2),
        number(core, 56, 2),
    );
    assert!(
        count > 1 && count < 0xffff,
        "segment count {count} not supported"
    );
    (0..count)
        .map(|i| table + i * size)
        .filter(|&header| number(core, header, 4) == 1)
        .map(|header| {
            let start = number(core, header + 8, 8);
            core.get(start..start + number(core, header + 32, 8))
                .expect("core file truncated")
        })
        .collect()
}

/// Are the halves of the key, a part of the plaintext, of the buffer and the marker in the dump?
fn found(core: &[u8]) -> [bool; 5] {
    let segments = memory(core);
    [
        (key_byte as fn(usize) -> u8, 0),
        (key_byte, 16),
        (text_byte, 64),
        (buffer_byte, 16),
        (marker_byte, 16),
    ]
    .map(|(byte, from)| {
        let wanted: Vec<u8> = (from..from + 16).map(byte).collect();
        segments
            .iter()
            .any(|segment| segment.windows(16).any(|window| window == wanted))
    })
}

#[test]
fn a_core_dump_contains_neither_stack_region_nor_buffer() {
    if let Ok(mode) = std::env::var(CHILD) {
        crash(&mode);
        return;
    }
    for (mode, expected) in [
        ("direct", [true; 5]),
        ("secretmem", [false, false, false, false, true]),
        ("mlock", [false, false, false, false, true]),
    ] {
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("core-{}-{mode}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "a_core_dump_contains_neither_stack_region_nor_buffer",
            ])
            .args(["--nocapture", "--test-threads=1"])
            .env(CHILD, mode)
            .current_dir(&dir)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let pid = child.id();
        let out = child.wait_with_output().unwrap();
        assert_eq!(out.status.signal(), Some(6), "{mode}: {out:?}");
        let core = core_of(pid, &dir);
        std::fs::remove_dir_all(&dir).unwrap();
        match core {
            Ok(core) => assert_eq!(
                found(&core),
                expected,
                "{mode}: key halves, plaintext, buffer, marker"
            ),
            Err(reason) if std::env::var_os(REQUIRED).is_none() => {
                println!("NOT TESTED: {reason}");
                return;
            }
            Err(reason) => panic!("{mode}: no core dump: {reason}"),
        }
    }
}
