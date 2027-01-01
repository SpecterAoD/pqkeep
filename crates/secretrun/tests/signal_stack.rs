//! Handlers with `SA_ONSTACK` during `run` (#634): the kernel saves the registers of the call on a locked stack of `run`
//! and not on the program's alternate stack, and a handler that calls `run` keeps its own stack.
#![cfg(target_os = "linux")]
// Tests may use unwrap/expect.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common {
    pub mod allocator;
    pub mod registers;
}

use common::registers::{INVERTED as GENERAL_INVERTED, fill};
use secretrun::{Limits, Public, run};
use std::ffi::c_int;
use std::hint::black_box;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::{mem, ptr};

/// The value in the vector registers; memory holds only its complement.
const INVERTED: u128 = 0x0011_2233_4455_6677_8899_aabb_ccdd_eeff;
const LIMITS: Limits = Limits::kib(256, 64);

/// Signals handled, and where the last handler ran.
static HANDLED: AtomicUsize = AtomicUsize::new(0);
static HANDLER: AtomicUsize = AtomicUsize::new(0);

/// Uses some of its stack, like a real handler.
extern "C" fn on_signal(_: c_int) {
    let mut frame = black_box([0u8; 1024]);
    HANDLER.store(black_box(&raw mut frame).addr(), SeqCst);
    HANDLED.fetch_add(1, SeqCst);
}

fn install(signal: c_int, handler: extern "C" fn(c_int)) {
    // SAFETY: The zeroed `sigaction` is valid; the handlers use only atomics, system calls and `run`.
    unsafe {
        let mut action: libc::sigaction = mem::zeroed();
        action.sa_sigaction = handler as usize;
        action.sa_flags = libc::SA_ONSTACK | libc::SA_RESTART;
        assert_eq!(
            libc::sigaction(signal, &raw const action, ptr::null_mut()),
            0
        );
    }
}

/// Puts the values into registers that a call may change and raises `SIGUSR1` before any of them is needed.
#[inline(never)]
fn load_and_signal(inverted: &u128) {
    // SAFETY: Both have no failure mode.
    let (process, thread) = unsafe { (libc::getpid(), libc::gettid()) };
    #[cfg(target_arch = "x86_64")]
    // SAFETY: Reads 16 bytes of the reference; changes only the declared registers. `tgkill` accesses no memory.
    unsafe {
        core::arch::asm!(
            "movdqu xmm12, [{p}]", "pcmpeqd xmm13, xmm13", "pxor xmm12, xmm13", "movdqa xmm15, xmm12",
            p = in(reg) inverted, out("xmm12") _, out("xmm13") _, out("xmm15") _, options(nostack, readonly)
        );
        fill();
        core::arch::asm!(
            "syscall", inlateout("rax") libc::SYS_tgkill => _, in("rdi") process, in("rsi") thread,
            in("rdx") libc::SIGUSR1, out("rcx") _, out("r11") _
        );
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: Reads 16 bytes of the reference; changes only the declared registers. `tgkill` accesses no memory.
    unsafe {
        core::arch::asm!(
            "ldr q20, [{p}]", "mvn v20.16b, v20.16b", "mov v21.16b, v20.16b", "mov v30.16b, v20.16b",
            p = in(reg) inverted, out("v20") _, out("v21") _, out("v30") _, options(nostack, readonly)
        );
        fill();
        core::arch::asm!(
            "svc #0", in("x8") libc::SYS_tgkill, inlateout("x0") i64::from(process) => _, in("x1") thread,
            in("x2") libc::SIGUSR1
        );
    }
}

/// An alternate signal stack of this thread, never released.
struct Alternate {
    start: *mut u64,
    size: usize,
}

impl Alternate {
    fn install() -> Self {
        let size = 64 * 1024;
        // SAFETY: A new private mapping, used only as this thread's alternate stack.
        unsafe {
            let access = libc::PROT_READ | libc::PROT_WRITE;
            let flags = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS;
            let start = libc::mmap(ptr::null_mut(), size, access, flags, -1, 0);
            assert_ne!(start, libc::MAP_FAILED);
            let stack = libc::stack_t {
                ss_sp: start,
                ss_flags: 0,
                ss_size: size,
            };
            assert_eq!(libc::sigaltstack(&raw const stack, ptr::null_mut()), 0);
            Self {
                start: start.cast(),
                size,
            }
        }
    }

    fn contains(&self, address: usize) -> bool {
        address.wrapping_sub(self.start.addr()) < self.size
    }

    /// Copies of the general and of the vector value; zeroes the stack.
    fn take_copies(&self) -> [usize; 2] {
        // SAFETY: The mapping is initialised and aligned, and no handler is running.
        let words = unsafe { std::slice::from_raw_parts_mut(self.start, self.size / 8) };
        let general = words.iter().filter(|w| **w == !GENERAL_INVERTED).count();
        let vector = words
            .windows(2)
            .filter(|pair| u128::from(!pair[0]) | u128::from(!pair[1]) << 64 == INVERTED)
            .count();
        words.fill(0);
        [general, vector]
    }

    fn is_installed(&self) -> bool {
        // SAFETY: Only queries; the zeroed `stack_t` is valid and writable.
        let now = unsafe {
            let mut now: libc::stack_t = mem::zeroed();
            assert_eq!(libc::sigaltstack(ptr::null(), &raw mut now), 0);
            now
        };
        now.ss_sp == self.start.cast() && now.ss_size == self.size && now.ss_flags == 0
    }
}

fn blocked_signals() -> Vec<c_int> {
    // SAFETY: Only queries; the zeroed `sigset_t` is valid and writable.
    unsafe {
        let mut set: libc::sigset_t = mem::zeroed();
        libc::pthread_sigmask(libc::SIG_BLOCK, ptr::null(), &raw mut set);
        (1..=64)
            .filter(|signal| libc::sigismember(&raw const set, *signal) == 1)
            .collect()
    }
}

/// One test: handlers and counters belong to the process.
#[test]
fn registers_and_nested_handlers_stay_apart_from_the_programs_signal_stack() {
    install(libc::SIGUSR1, on_signal);
    let alternate = Alternate::install();
    registers_of_the_call_do_not_reach_it(&alternate);
    everything_is_put_back(&alternate);
    a_handler_that_calls_run_keeps_its_stack(&alternate);
}

fn registers_of_the_call_do_not_reach_it(alternate: &Alternate) {
    let inverted = black_box(INVERTED);
    // Control: the same signal outside.
    load_and_signal(&inverted);
    assert!(alternate.contains(HANDLER.load(SeqCst)));
    let [general, vector] = alternate.take_copies();
    assert!(general > 0 && vector > 0, "control: {general} {vector}");

    for _ in 0..3 {
        run(LIMITS, Public(&inverted), |Public(inverted)| {
            load_and_signal(inverted);
        })
        .unwrap();
        assert!(!alternate.contains(HANDLER.load(SeqCst)));
    }
    assert_eq!(HANDLED.load(SeqCst), 4, "signals lost");
    assert_eq!(alternate.take_copies(), [0, 0], "registers of the call");
}

fn everything_is_put_back(alternate: &Alternate) {
    let before = blocked_signals();
    run(LIMITS, (), |()| assert!(blocked_signals_are_few())).unwrap();
    let panicked = std::panic::catch_unwind(|| {
        run(LIMITS, (), |()| -> () {
            std::panic::resume_unwind(Box::new(()))
        })
        .unwrap();
    });
    assert!(panicked.is_err());
    assert!(alternate.is_installed());
    assert_eq!(blocked_signals(), before);
    // The next signal uses it again.
    // SAFETY: The handler is installed.
    unsafe { libc::raise(libc::SIGUSR1) };
    assert!(alternate.contains(HANDLER.load(SeqCst)));
}

/// Signals work during the call.
fn blocked_signals_are_few() -> bool {
    !blocked_signals().contains(&libc::SIGUSR1)
}

/// 1: running, 2: its local variables were changed, 3: intact.
static NESTED: AtomicUsize = AtomicUsize::new(0);

extern "C" fn calls_run(_: c_int) {
    // A frame that a second handler starting at the top would overwrite.
    let mark = black_box([0x5au8; 1024]);
    NESTED.store(1, SeqCst);
    // The timer adds signals at any point, also while the stacks change.
    for _ in 0..300 {
        run(LIMITS, (), |()| {
            // SAFETY: The handler is installed.
            unsafe { libc::raise(libc::SIGUSR1) };
        })
        .unwrap();
    }
    let intact = black_box(&mark).iter().all(|byte| *byte == 0x5a);
    NESTED.store(if intact { 3 } else { 2 }, SeqCst);
}

fn timer(microseconds: libc::suseconds_t) {
    let time = libc::timeval {
        tv_sec: 0,
        tv_usec: microseconds,
    };
    let timer = libc::itimerval {
        it_interval: time,
        it_value: time,
    };
    // SAFETY: `timer` is valid. The signal can reach another thread of the test program; its handler only counts.
    let set = unsafe { libc::setitimer(libc::ITIMER_REAL, &raw const timer, ptr::null_mut()) };
    assert_eq!(set, 0);
}

fn a_handler_that_calls_run_keeps_its_stack(alternate: &Alternate) {
    install(libc::SIGALRM, on_signal);
    install(libc::SIGUSR2, calls_run);
    timer(50);
    // SAFETY: The handler is installed. Nothing else is interrupted here, so it may allocate.
    unsafe { libc::raise(libc::SIGUSR2) };
    timer(0);
    assert_eq!(NESTED.load(SeqCst), 3, "2: overwritten");
    assert!(alternate.is_installed());
}
