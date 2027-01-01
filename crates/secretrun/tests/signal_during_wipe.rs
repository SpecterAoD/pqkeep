//! A signal that arrives while the secret stack is wiped runs on the normal stack, unless its handler uses `SA_ONSTACK`.
//! The kernel saves the registers there, so `run` must have cleared them before it leaves the secret stack.
#![cfg(target_os = "linux")]
// Tests may use unwrap/expect.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common {
    pub mod allocator;
    pub mod registers;
}

use common::registers::{INVERTED as GENERAL_INVERTED, fill};
use secretrun::{Limits, Public, run};
use std::ffi::{c_int, c_void};
use std::hint::black_box;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

/// The value in the vector registers; memory holds only its complement.
const INVERTED: u128 = 0x0011_2233_4455_6677_8899_aabb_ccdd_eeff;

/// Page whose next write faults, its size, what the handler found and where the kernel put the frame.
static PAGE: AtomicUsize = AtomicUsize::new(0);
static SIZE: AtomicUsize = AtomicUsize::new(0);
static FOUND: AtomicUsize = AtomicUsize::new(0);
static FOUND_GENERAL: AtomicUsize = AtomicUsize::new(0);
static FRAME: AtomicUsize = AtomicUsize::new(0);

fn protect(page: usize, access: c_int) {
    let start = std::ptr::with_exposed_provenance_mut::<c_void>(page);
    // SAFETY: `page` is one mapped page of this test; nothing relies on its access rights meanwhile.
    if unsafe { libc::mprotect(start, SIZE.load(SeqCst), access) } != 0 {
        std::process::abort();
    }
}

/// How many saved general and x87 registers hold their value.
#[cfg(target_arch = "x86_64")]
fn saved_general(context: &libc::ucontext_t) -> usize {
    // SAFETY: The kernel points `fpregs` to the saved register state in the signal frame.
    let state = unsafe { &*context.uc_mcontext.fpregs };
    let x87 = state._st.iter().map(|register| {
        (0..4).fold(0u64, |v, i| {
            v | u64::from(register.significand[i]) << (16 * i)
        })
    });
    let general = context.uc_mcontext.gregs.iter().map(|r| r.cast_unsigned());
    general
        .chain(x87)
        .filter(|v| *v == !GENERAL_INVERTED)
        .count()
}

/// How many saved general registers hold their value.
#[cfg(target_arch = "aarch64")]
fn saved_general(context: &libc::ucontext_t) -> usize {
    let general = context.uc_mcontext.regs.iter();
    general.filter(|v| **v == !GENERAL_INVERTED).count()
}

/// How many saved vector registers hold the value.
#[cfg(target_arch = "x86_64")]
fn saved_copies(context: &libc::ucontext_t) -> usize {
    // SAFETY: The kernel points `fpregs` to the saved register state in the signal frame.
    let state = unsafe { &*context.uc_mcontext.fpregs };
    state
        ._xmm
        .iter()
        .filter(|reg| {
            let value = (0..4).fold(0u128, |v, i| v | u128::from(reg.element[i]) << (32 * i));
            value == !INVERTED
        })
        .count()
}

/// How many saved vector registers hold the value.
#[cfg(target_arch = "aarch64")]
fn saved_copies(context: &libc::ucontext_t) -> usize {
    /// Magic number of the kernel's `fpsimd_context`, which starts the last 4096 bytes of `mcontext_t`.
    const FPSIMD_MAGIC: u32 = 0x4650_8001;
    let machine = std::ptr::from_ref(&context.uc_mcontext);
    // SAFETY: Inside `mcontext_t`; the record is 16-byte aligned. Behind it the kernel leaves old stack content.
    let (magic, registers) = unsafe {
        let record = machine.byte_add(size_of::<libc::mcontext_t>() - 4096);
        (
            record.cast::<u32>().read(),
            &*record.byte_add(16).cast::<[u128; 32]>(),
        )
    };
    if magic != FPSIMD_MAGIC {
        std::process::abort();
    }
    registers.iter().filter(|&&reg| reg == !INVERTED).count()
}

/// Looks at the frame and lets the interrupted write continue.
extern "C" fn on_fault(_: c_int, info: *mut libc::siginfo_t, context: *mut c_void) {
    let page = PAGE.load(SeqCst);
    // SAFETY: The kernel passes valid pointers to a `SA_SIGINFO` handler, `si_addr` belongs to `SIGSEGV`.
    let (address, context) = unsafe {
        let context = context.cast::<libc::ucontext_t>();
        ((*info).si_addr().addr(), &*context)
    };
    if page == 0 || address.wrapping_sub(page) >= SIZE.load(SeqCst) {
        std::process::abort();
    }
    FOUND.store(saved_copies(context), SeqCst);
    FOUND_GENERAL.store(saved_general(context), SeqCst);
    FRAME.store(std::ptr::from_ref(context).addr(), SeqCst);
    protect(page, libc::PROT_READ | libc::PROT_WRITE);
}

/// Puts the value into registers that a call may change, without writing it to memory.
#[inline(never)]
fn load(inverted: &u128) {
    #[cfg(target_arch = "x86_64")]
    // SAFETY: Reads 16 bytes of the reference; changes only the declared registers.
    unsafe {
        core::arch::asm!(
            "movdqu xmm12, [{p}]", "pcmpeqd xmm13, xmm13", "pxor xmm12, xmm13", "movdqa xmm15, xmm12",
            p = in(reg) inverted, out("xmm12") _, out("xmm13") _, out("xmm15") _, options(nostack, readonly)
        );
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: Reads 16 bytes of the reference; changes only the declared registers.
    unsafe {
        core::arch::asm!(
            "ldr q20, [{p}]", "mvn v20.16b, v20.16b", "mov v21.16b, v20.16b", "mov v30.16b, v20.16b",
            p = in(reg) inverted, out("v20") _, out("v21") _, out("v30") _, options(nostack, readonly)
        );
    }
}

/// Makes the next write to the page fault.
fn arm(page: usize) {
    PAGE.store(page, SeqCst);
    FRAME.store(0, SeqCst);
    protect(page, libc::PROT_READ);
}

/// Installs `on_fault` for `SIGSEGV` and stores and returns the page size.
fn install_handler() -> usize {
    // SAFETY: `sysconf` and `sigaction` with a handler that only uses atomics and system calls; the zeroed
    // `sigaction` is a valid value. No `SA_ONSTACK`: this is the case under test.
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = on_fault as extern "C" fn(_, _, _) as usize;
        action.sa_flags = libc::SA_SIGINFO;
        assert_eq!(
            libc::sigaction(libc::SIGSEGV, &raw const action, std::ptr::null_mut()),
            0
        );
        let page_size = usize::try_from(libc::sysconf(libc::_SC_PAGESIZE)).unwrap();
        SIZE.store(page_size, SeqCst);
        page_size
    }
}

#[test]
fn a_signal_during_the_wipe_does_not_save_the_registers_of_the_call_on_the_normal_stack() {
    let page_size = install_handler();
    let inverted = black_box(INVERTED);
    let here = std::ptr::from_ref(&inverted).addr();

    // Control: the same signal while the registers hold the value.
    // SAFETY: New private mapping of one page, never released.
    let page = unsafe {
        let access = libc::PROT_READ | libc::PROT_WRITE;
        let flags = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS;
        libc::mmap(std::ptr::null_mut(), page_size, access, flags, -1, 0)
    };
    assert_ne!(page, libc::MAP_FAILED);
    arm(page.expose_provenance());
    load(&inverted);
    fill();
    // SAFETY: The handler makes the page writable, then the write is repeated.
    unsafe { page.cast::<u8>().write_volatile(1) };
    assert!(
        FOUND.load(SeqCst) > 0,
        "the control is not visible in the signal frame"
    );
    // All eight x87 registers and at least one general one: the write itself needs some of these.
    let x87 = if cfg!(target_arch = "x86_64") { 8 } else { 0 };
    assert!(
        FOUND_GENERAL.load(SeqCst) > x87,
        "general or x87 control: {FOUND_GENERAL:?}"
    );

    let input = Public((&inverted, page_size));
    run(
        Limits::kib(1024, 64),
        input,
        |Public((inverted, page_size))| {
            let local = black_box(0u8);
            // Below everything the call uses, so that only the wipe writes there.
            let page = std::ptr::from_ref(&local).addr() / page_size * page_size - 4 * page_size;
            arm(page);
            load(inverted);
            fill();
        },
    )
    .unwrap();
    let frame = FRAME.load(SeqCst);
    assert!(
        frame != 0 && frame.abs_diff(here) < 64 * 1024,
        "the signal did not arrive on the normal stack"
    );
    assert_eq!(
        FOUND.load(SeqCst),
        0,
        "vector registers saved on the normal stack"
    );
    assert_eq!(
        FOUND_GENERAL.load(SeqCst),
        0,
        "general or x87 registers saved on the normal stack"
    );
}
