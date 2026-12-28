//! What other processes see of a running [`run`] and of a buffer (#150): reading from outside, `fork` and open descriptors.
//! The probing process is the parent, so the kernel lets it attach: what stops it is the memory itself.

// Tests may use unwrap/expect.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common {
    pub mod allocator;
}

use rustix::process::{Resource, getrlimit, setrlimit};
use secretrun::{Limits, SecretBytes, run};
use std::hint::black_box;
use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};

const CHILD: &str = "SECRETRUN_BOUNDARY_CHILD";
const LIMITS: Limits = Limits::kib(512, 4096);
#[path = "common/process_read.rs"]
mod process_read;

/// Addresses in the child: ordinary memory, a local on the secret stack, a value in the heap region, a buffer.
static PLACES: [AtomicUsize; 4] = [const { AtomicUsize::new(0) }; 4];
static DONE: AtomicBool = AtomicBool::new(false);

/// Keeps a value on the secret stack and one in the region until `DONE`.
#[inline(never)]
fn hold(inverted: &[u8; 32]) {
    let local = black_box(inverted.map(|byte| !byte));
    let heap = black_box(local.to_vec());
    PLACES[1].store(local.as_ptr().addr(), SeqCst);
    PLACES[2].store(heap.as_ptr().addr(), SeqCst);
    while !DONE.load(SeqCst) {
        std::thread::yield_now();
    }
    black_box((&local, &heap));
}

/// Child: holds the secrets in one thread, reports their addresses and what a forked process sees of them.
fn hold_until_stdin_closes(mode: &str) {
    let mut inverted = [0u8; 32];
    std::fs::File::open("/dev/urandom")
        .unwrap()
        .read_exact(&mut inverted)
        .unwrap();
    // Deliberate ordinary-memory access control; this is not a residue scan.
    let ordinary: &'static [u8] = black_box(inverted.map(|byte| !byte).to_vec()).leak();
    PLACES[0].store(ordinary.as_ptr().addr(), SeqCst);
    let weaker = mode == "mlock";
    let limits = if weaker {
        // Without a free descriptor there is no `memfd_secret`, so the permitted `mlock` memory is used.
        let mut files = getrlimit(Resource::Nofile);
        files.current = Some(0);
        setrlimit(Resource::Nofile, files).unwrap();
        LIMITS.allow_mlock(true)
    } else {
        LIMITS
    };
    let mut buffer = SecretBytes::zeroed_allow_mlock(32, weaker).unwrap();
    for (out, byte) in buffer.expose_mut().iter_mut().zip(inverted) {
        *out = !byte;
    }
    PLACES[3].store(buffer.expose().as_ptr().addr(), SeqCst);
    let worker = std::thread::spawn(move || {
        run(
            limits,
            secretrun::Public(&inverted),
            |secretrun::Public(p)| hold(p),
        )
        .unwrap();
    });
    while PLACES.iter().any(|place| place.load(SeqCst) == 0) {
        assert!(!worker.is_finished(), "run failed");
        std::thread::yield_now();
    }
    let [ordinary, stack, heap, buffer_at] = PLACES.each_ref().map(|place| place.load(SeqCst));
    println!(
        "\nplaces {ordinary} {stack} {heap} {buffer_at} {} {}",
        mapped_after_fork(),
        inverted_hex(&inverted)
    );
    std::io::stdout().flush().unwrap();
    std::io::stdin().read_to_end(&mut Vec::new()).unwrap();
    DONE.store(true, SeqCst);
    worker.join().unwrap();
}

fn inverted_hex(inverted: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut encoded = String::with_capacity(inverted.len() * 2);
    for byte in inverted {
        write!(encoded, "{byte:02x}").unwrap();
    }
    encoded
}

/// Bit mask of the `PLACES` that are still mapped in a forked process.
fn mapped_after_fork() -> i32 {
    // SAFETY: The forked process only calls `mincore` and `_exit`, both allowed with other threads around.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork measurement failed");
    if pid == 0 {
        let mut mask = 0;
        for (bit, place) in PLACES.iter().enumerate() {
            let page = place.load(SeqCst) & !(page_size() - 1);
            let mut resident = 0u8;
            // SAFETY: `mincore` only queries the mapping of one page; it does not dereference the address.
            if unsafe { libc::mincore(page as *mut _, 1, &raw mut resident) } == 0 {
                mask |= 1 << bit;
            }
        }
        // SAFETY: The forked process must not return into the test harness.
        unsafe { libc::_exit(mask) };
    }
    let mut status = 0;
    // SAFETY: `pid` is our child and `status` is writable.
    assert_eq!(unsafe { libc::waitpid(pid, &raw mut status, 0) }, pid);
    assert!(libc::WIFEXITED(status), "forked process died: {status:#x}");
    libc::WEXITSTATUS(status)
}

fn page_size() -> usize {
    rustix::param::page_size()
}

struct Holder {
    process: Child,
    places: [usize; 4],
    mapped_after_fork: i32,
    inverted: [u8; 32],
}

/// Starts this test program again as the process that holds the secrets.
fn holder(test: &str, mode: &str) -> Holder {
    let mut process = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", test, "--nocapture", "--test-threads=1"])
        .env(CHILD, mode)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let line = read_places(&mut process);
    let fields: Vec<_> = line.split(' ').skip(1).collect();
    let numbers: Vec<usize> = fields[..5]
        .iter()
        .map(|word| word.parse().unwrap())
        .collect();
    assert_eq!(fields[5].len(), 64);
    let inverted =
        std::array::from_fn(|i| u8::from_str_radix(&fields[5][i * 2..i * 2 + 2], 16).unwrap());
    Holder {
        process,
        places: [numbers[0], numbers[1], numbers[2], numbers[3]],
        mapped_after_fork: i32::try_from(numbers[4]).unwrap(),
        inverted,
    }
}

fn read_places(process: &mut Child) -> String {
    let stdout = process.stdout.take().unwrap();
    let (sender, receiver) = std::sync::mpsc::channel();
    let reader = std::thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        let line = (&mut reader)
            .lines()
            .map(Result::unwrap)
            .find(|line| line.starts_with("places "));
        let _ = sender.send((line, reader.into_inner()));
    });
    let result = receiver.recv_timeout(std::time::Duration::from_secs(10));
    if result.is_err() {
        let _ = process.kill();
        let _ = process.wait();
    }
    reader.join().unwrap();
    let (line, stdout) = result.expect("holder startup timed out");
    // Keep the pipe open until child completion; libtest writes its final status there.
    process.stdout = Some(stdout);
    line.expect("holder did not report addresses")
}

impl Drop for Holder {
    fn drop(&mut self) {
        // Also reap a failed or unexpectedly stopped measurement child.
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

impl Holder {
    fn pid(&self) -> i32 {
        i32::try_from(self.process.id()).unwrap()
    }

    /// Ends the holder; it must have survived the probes.
    fn finish(mut self) {
        drop(self.process.stdin.take());
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            if let Some(status) = self.process.try_wait().unwrap() {
                assert!(status.success());
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "holder shutdown timed out"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }
}

/// Runs the child part in the holder process, else `check` for both kinds of memory.
fn with_holders(test: &str, check: impl Fn(&str, &Holder)) {
    if let Ok(mode) = std::env::var(CHILD) {
        hold_until_stdin_closes(&mode);
        return;
    }
    for mode in ["secretmem", "mlock"] {
        let holder = holder(test, mode);
        check(mode, &holder);
        holder.finish();
    }
}

/// `mlock` memory is readable for the same user, as documented. That is also the control that the addresses are right.
#[test]
fn another_process_cannot_read_stack_region_and_buffer() {
    with_holders(
        "another_process_cannot_read_stack_region_and_buffer",
        |mode, holder| {
            let pid = holder.pid();
            let readable = [true, mode == "mlock", mode == "mlock", mode == "mlock"];
            for (at, accessible) in holder.places.into_iter().zip(readable) {
                process_read::validate(
                    &process_read::proc_mem(pid, at),
                    &holder.inverted,
                    accessible,
                    libc::EIO,
                )
                .unwrap();
                process_read::validate(
                    &process_read::process_vm(pid, at),
                    &holder.inverted,
                    accessible,
                    libc::EFAULT,
                )
                .unwrap();
                process_read::validate(
                    &process_read::ptrace(pid, at),
                    &holder.inverted[..8],
                    accessible,
                    libc::EIO,
                )
                .unwrap();
            }
        },
    );
}

#[test]
fn a_forked_process_has_neither_stack_nor_region_nor_buffer() {
    with_holders(
        "a_forked_process_has_neither_stack_nor_region_nor_buffer",
        |mode, holder| {
            assert_eq!(
                holder.mapped_after_fork, 0b0001,
                "{mode}: only the ordinary memory may be mapped"
            );
        },
    );
}

/// The descriptor of the secret memory is closed before the call starts, so a child process cannot inherit it.
#[test]
fn no_descriptor_of_the_secret_memory_stays_open() {
    with_holders(
        "no_descriptor_of_the_secret_memory_stays_open",
        |mode, holder| {
            let pid = holder.pid();
            let maps = std::fs::read_to_string(format!("/proc/{pid}/maps")).unwrap();
            assert_eq!(
                maps.contains("secretmem"),
                mode == "secretmem",
                "control: the mapping is visible under this name"
            );
            let open: Vec<_> = std::fs::read_dir(format!("/proc/{pid}/fd"))
                .unwrap()
                .map(|entry| std::fs::read_link(entry.unwrap().path()).unwrap())
                .collect();
            assert!(open.len() >= 3, "control: standard streams are listed");
            assert!(
                !open
                    .iter()
                    .any(|to| to.to_string_lossy().contains("secretmem")),
                "{mode}: {open:?}"
            );
        },
    );
}
