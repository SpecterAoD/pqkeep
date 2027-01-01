//! Fills every register that a call may change with one value, and reads them directly after a function.

// Not every test program uses everything.
#![allow(dead_code)]

use std::arch::{asm, naked_asm};

/// The value in the registers; memory holds only its complement.
pub const INVERTED: u64 = 0x0123_4567_89ab_cdef;

/// The general registers a call may change.
#[cfg(all(target_arch = "x86_64", not(windows)))]
pub const GENERAL: [&str; 9] = ["rax", "rcx", "rdx", "r8", "r9", "r10", "r11", "rsi", "rdi"];
/// On Windows a call gives rsi and rdi back.
#[cfg(windows)]
pub const GENERAL: [&str; 7] = ["rax", "rcx", "rdx", "r8", "r9", "r10", "r11"];
/// The general registers a call may change. x30 is missing: every call writes its return address there.
#[cfg(target_arch = "aarch64")]
pub const GENERAL: [&str; 19] = [
    "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14",
    "x15", "x16", "x17", "x18",
];

#[cfg(all(target_arch = "x86_64", not(windows)))]
#[rustfmt::skip]
macro_rules! fill_rsi_rdi { () => { "mov rsi, rax; mov rdi, rax" }; }
#[cfg(windows)]
#[rustfmt::skip]
macro_rules! fill_rsi_rdi { () => { "" }; }

/// Puts the value into all of them and into the x87/MMX registers, without writing it to memory. Naked, so that no
/// compiler code before the return overwrites one.
#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
pub extern "C" fn fill() {
    naked_asm!(
        "mov rax, {0}", "not rax", "mov rcx, rax", "mov rdx, rax",
        fill_rsi_rdi!(),
        "mov r8, rax", "mov r9, rax", "mov r10, rax", "mov r11, rax",
        "movq mm0, rax", "movq mm1, rax", "movq mm2, rax", "movq mm3, rax", "movq mm4, rax",
        "movq mm5, rax", "movq mm6, rax", "movq mm7, rax", "emms", "ret",
        const INVERTED
    )
}

/// Puts the value into all of them, without writing it to memory. Naked, so that no compiler code before the return
/// overwrites one.
#[cfg(target_arch = "aarch64")]
#[unsafe(naked)]
pub extern "C" fn fill() {
    naked_asm!(
        "movz x0, #{0}", "movk x0, #{1}, lsl #16", "movk x0, #{2}, lsl #32", "movk x0, #{3}, lsl #48",
        "mvn x0, x0", "mov x1, x0", "mov x2, x0", "mov x3, x0", "mov x4, x0", "mov x5, x0", "mov x6, x0",
        "mov x7, x0", "mov x8, x0", "mov x9, x0", "mov x10, x0", "mov x11, x0", "mov x12, x0", "mov x13, x0",
        "mov x14, x0", "mov x15, x0", "mov x16, x0", "mov x17, x0", "mov x18, x0", "ret",
        const INVERTED & 0xffff, const INVERTED >> 16 & 0xffff, const INVERTED >> 32 & 0xffff, const INVERTED >> 48
    )
}

/// Runs `call` and returns the names of the registers that hold the value directly afterwards.
#[inline(never)]
pub fn after(call: extern "C" fn()) -> Vec<&'static str> {
    #[repr(C, align(16))]
    struct Dump {
        general: [u64; 32],
        /// `fxsave64` area; st0–st7 start at byte 32, 16 bytes each.
        x87: [[u64; 2]; 32],
    }
    let mut dump = Dump {
        general: [0; 32],
        x87: [[0; 2]; 32],
    };
    #[cfg(target_arch = "x86_64")]
    // SAFETY: Writes only `dump` (9 × 8 bytes, 512 bytes from the 16-byte aligned offset 256) through rbx, which `call`
    // preserves and the block restores; everything else is declared as clobbered. The stack is realigned for the call, with the 32 bytes
    // that Windows lets it use above the return address.
    unsafe {
        asm!(
            "push rbx", "push rbp", "mov rbx, rdi", "mov rbp, rsp", "and rsp, -16", "sub rsp, 32", "call rsi",
            "mov [rbx], rax", "mov [rbx+8], rcx", "mov [rbx+16], rdx", "mov [rbx+24], r8", "mov [rbx+32], r9",
            "mov [rbx+40], r10", "mov [rbx+48], r11", "mov [rbx+56], rsi", "mov [rbx+64], rdi", "fxsave64 [rbx+256]",
            "mov rsp, rbp", "pop rbp", "pop rbx",
            in("rdi") &raw mut dump, in("rsi") call, clobber_abi("sysv64")
        );
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: Writes only `dump` (19 × 8 bytes) through x19, which `call` preserves and the block restores; everything
    // else is declared as clobbered.
    unsafe {
        asm!(
            "stp x19, x20, [sp, #-16]!", "mov x19, x0", "blr x1",
            "stp x0, x1, [x19]", "stp x2, x3, [x19, #16]", "stp x4, x5, [x19, #32]", "stp x6, x7, [x19, #48]",
            "stp x8, x9, [x19, #64]", "stp x10, x11, [x19, #80]", "stp x12, x13, [x19, #96]",
            "stp x14, x15, [x19, #112]", "stp x16, x17, [x19, #128]", "str x18, [x19, #144]",
            "ldp x19, x20, [sp], #16",
            in("x0") &raw mut dump, in("x1") call, clobber_abi("C")
        );
    }
    let general = GENERAL.iter().zip(dump.general);
    let x87 = std::iter::repeat(&"x87").zip(dump.x87[2..10].iter().map(|register| register[0]));
    general
        .chain(x87)
        .filter(|(_, value)| *value == !INVERTED)
        .map(|(name, _)| *name)
        .collect()
}
