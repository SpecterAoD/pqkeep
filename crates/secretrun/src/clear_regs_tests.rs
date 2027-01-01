//! Register clearing tests: fill registers, read them (positive control), clear, read again.
#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use super::{clear_registers, clear_vector_registers};
use std::hint::black_box;

#[cfg(target_arch = "x86_64")]
pub(crate) const REGS: usize = 16;
#[cfg(target_arch = "aarch64")]
pub(crate) const REGS: usize = 32;

pub(crate) type Dump = [[u8; 16]; REGS];

/// Fills each register with its own non-zero pattern.
#[cfg(target_arch = "x86_64")]
#[inline(never)]
pub(crate) fn fill(pattern: &[[u8; 16]; REGS]) {
    // SAFETY: Reads 16 × 16 bytes from `pattern`; changes only registers declared as clobbered.
    unsafe {
        vector_asm!(
            "movups xmm0, [{0}]", "movups xmm1, [{0}+16]", "movups xmm2, [{0}+32]", "movups xmm3, [{0}+48]",
            "movups xmm4, [{0}+64]", "movups xmm5, [{0}+80]", "movups xmm6, [{0}+96]", "movups xmm7, [{0}+112]",
            "movups xmm8, [{0}+128]", "movups xmm9, [{0}+144]", "movups xmm10, [{0}+160]", "movups xmm11, [{0}+176]",
            "movups xmm12, [{0}+192]", "movups xmm13, [{0}+208]", "movups xmm14, [{0}+224]", "movups xmm15, [{0}+240]";
            [in(reg) pattern.as_ptr(),] ; options(nostack, readonly, preserves_flags)
        );
    };
}

/// Writes all registers to `out`.
#[cfg(target_arch = "x86_64")]
#[inline(never)]
pub(crate) fn dump(out: &mut Dump) {
    // SAFETY: Writes 16 × 16 bytes to `out`; the registers stay unchanged.
    unsafe {
        core::arch::asm!(
            "movups [{0}], xmm0", "movups [{0}+16], xmm1", "movups [{0}+32], xmm2", "movups [{0}+48], xmm3",
            "movups [{0}+64], xmm4", "movups [{0}+80], xmm5", "movups [{0}+96], xmm6", "movups [{0}+112], xmm7",
            "movups [{0}+128], xmm8", "movups [{0}+144], xmm9", "movups [{0}+160], xmm10", "movups [{0}+176], xmm11",
            "movups [{0}+192], xmm12", "movups [{0}+208], xmm13", "movups [{0}+224], xmm14", "movups [{0}+240], xmm15",
            in(reg) out.as_mut_ptr(), options(nostack, preserves_flags)
        );
    };
}

/// Fills each register with its own non-zero pattern.
#[cfg(target_arch = "aarch64")]
#[inline(never)]
pub(crate) fn fill(pattern: &[[u8; 16]; REGS]) {
    // SAFETY: Reads 32 × 16 bytes from `pattern`; changes only registers declared as clobbered.
    unsafe {
        vector_asm!(
            "ldp q0, q1, [{0}]", "ldp q2, q3, [{0}, #32]", "ldp q4, q5, [{0}, #64]", "ldp q6, q7, [{0}, #96]",
            "ldp q8, q9, [{0}, #128]", "ldp q10, q11, [{0}, #160]", "ldp q12, q13, [{0}, #192]",
            "ldp q14, q15, [{0}, #224]", "ldp q16, q17, [{0}, #256]", "ldp q18, q19, [{0}, #288]",
            "ldp q20, q21, [{0}, #320]", "ldp q22, q23, [{0}, #352]", "ldp q24, q25, [{0}, #384]",
            "ldp q26, q27, [{0}, #416]", "ldp q28, q29, [{0}, #448]", "ldp q30, q31, [{0}, #480]";
            [in(reg) pattern.as_ptr(),] ; options(nostack, readonly, preserves_flags)
        );
    };
}

/// Writes all registers to `out`.
#[cfg(target_arch = "aarch64")]
#[inline(never)]
pub(crate) fn dump(out: &mut Dump) {
    // SAFETY: Writes 32 × 16 bytes to `out`; the registers stay unchanged.
    unsafe {
        core::arch::asm!(
            "stp q0, q1, [{0}]", "stp q2, q3, [{0}, #32]", "stp q4, q5, [{0}, #64]", "stp q6, q7, [{0}, #96]",
            "stp q8, q9, [{0}, #128]", "stp q10, q11, [{0}, #160]", "stp q12, q13, [{0}, #192]",
            "stp q14, q15, [{0}, #224]", "stp q16, q17, [{0}, #256]", "stp q18, q19, [{0}, #288]",
            "stp q20, q21, [{0}, #320]", "stp q22, q23, [{0}, #352]", "stp q24, q25, [{0}, #384]",
            "stp q26, q27, [{0}, #416]", "stp q28, q29, [{0}, #448]", "stp q30, q31, [{0}, #480]",
            in(reg) out.as_mut_ptr(), options(nostack, preserves_flags)
        );
    };
}

/// Which bytes of register `r` are observable after `fill` returns: the ABI makes the callee restore
/// aarch64 d8–15 and, on Windows, xmm6–15. On aarch64 the restore loads a D register, which also zeroes the upper half, so nothing is
/// checkable there. For a caller nothing changes, as the ABI restores exactly these parts after the sensitive call too.
fn observable(r: usize) -> core::ops::Range<usize> {
    let callee_saved = if cfg!(target_arch = "aarch64") {
        (8..16).contains(&r)
    } else {
        cfg!(windows) && r >= 6
    };
    if callee_saved { 0..0 } else { 0..16 }
}

/// Zeroes the non-observable bytes.
pub(crate) fn visible(dump: &Dump) -> Dump {
    let mut out = [[0u8; 16]; REGS];
    for (r, reg) in dump.iter().enumerate() {
        let range = observable(r);
        out[r][range.clone()].copy_from_slice(&reg[range]);
    }
    out
}

pub(crate) fn pattern() -> [[u8; 16]; REGS] {
    let mut p = [[0u8; 16]; REGS];
    for (i, reg) in p.iter_mut().enumerate() {
        reg.fill(0xA0 | u8::try_from(i % 16).unwrap());
    }
    p
}

#[test]
fn registers_hold_the_pattern_before_and_are_zero_after_clearing() {
    let wanted = pattern();
    let mut before = [[0u8; 16]; REGS];
    let mut after = [[0u8; 16]; REGS];
    fill(black_box(&wanted));
    dump(&mut before);
    // Positive control.
    assert_eq!(
        visible(&before),
        visible(&wanted),
        "fill/dump control failed"
    );
    fill(black_box(&wanted));
    assert!(clear_vector_registers());
    dump(&mut after);
    assert_eq!(visible(&after), [[0u8; 16]; REGS], "registers not cleared");
}

#[test]
fn clearing_does_not_disturb_surrounding_computation() {
    let values: Vec<f64> = (1..=64).map(f64::from).collect();
    let before: f64 = values.iter().map(|v| v * 1.5).sum();
    let during = black_box(values.iter().map(|v| v * 1.5).sum::<f64>());
    assert!(clear_vector_registers());
    let after: f64 = values.iter().map(|v| v * 1.5).sum();
    assert!((before - during).abs() < f64::EPSILON && (before - after).abs() < f64::EPSILON);
}

// The non-AVX fallback would otherwise never run on AVX machines.
#[cfg(target_arch = "x86_64")]
#[test]
fn the_sse_fallback_clears_all_registers_too() {
    let wanted = pattern();
    let mut after = [[0u8; 16]; REGS];
    fill(black_box(&wanted));
    super::clear_sse();
    dump(&mut after);
    assert_eq!(visible(&after), [[0u8; 16]; REGS], "registers not cleared");
}

/// zmm16–31 followed by k0–k7 (low 16 bits each).
#[cfg(target_arch = "x86_64")]
type Dump512 = [u64; 16 * 8 + 8];

/// Runs `between` with zmm16–31 and k0–k7 filled and returns what they hold afterwards. `between` must be a plain
/// function that does not use these registers itself. Only with AVX-512F.
#[cfg(target_arch = "x86_64")]
#[inline(never)]
fn after_filling_avx512(between: extern "sysv64" fn()) -> Dump512 {
    let mut memory: Dump512 = [0x5A5A_5A5A_5A5A_5A5A; 136];
    // SAFETY: The caller checked AVX-512F. Reads and writes only `memory` (16 × 64 + 8 × 8 bytes) through rbx, which the
    // called function preserves; everything else is declared as clobbered. The stack is realigned for the call.
    unsafe {
        core::arch::asm!(
            "push rbx", "push rbp", "mov rbx, rdi", "mov rbp, rsp", "and rsp, -64",
            "vmovdqu64 zmm16, [rbx]", "vmovdqu64 zmm17, [rbx+64]", "vmovdqu64 zmm18, [rbx+128]",
            "vmovdqu64 zmm19, [rbx+192]", "vmovdqu64 zmm20, [rbx+256]", "vmovdqu64 zmm21, [rbx+320]",
            "vmovdqu64 zmm22, [rbx+384]", "vmovdqu64 zmm23, [rbx+448]", "vmovdqu64 zmm24, [rbx+512]",
            "vmovdqu64 zmm25, [rbx+576]", "vmovdqu64 zmm26, [rbx+640]", "vmovdqu64 zmm27, [rbx+704]",
            "vmovdqu64 zmm28, [rbx+768]", "vmovdqu64 zmm29, [rbx+832]", "vmovdqu64 zmm30, [rbx+896]",
            "vmovdqu64 zmm31, [rbx+960]",
            "kmovw k0, [rbx+1024]", "kmovw k1, [rbx+1032]", "kmovw k2, [rbx+1040]", "kmovw k3, [rbx+1048]",
            "kmovw k4, [rbx+1056]", "kmovw k5, [rbx+1064]", "kmovw k6, [rbx+1072]", "kmovw k7, [rbx+1080]",
            "call rsi",
            "vmovdqu64 [rbx], zmm16", "vmovdqu64 [rbx+64], zmm17", "vmovdqu64 [rbx+128], zmm18",
            "vmovdqu64 [rbx+192], zmm19", "vmovdqu64 [rbx+256], zmm20", "vmovdqu64 [rbx+320], zmm21",
            "vmovdqu64 [rbx+384], zmm22", "vmovdqu64 [rbx+448], zmm23", "vmovdqu64 [rbx+512], zmm24",
            "vmovdqu64 [rbx+576], zmm25", "vmovdqu64 [rbx+640], zmm26", "vmovdqu64 [rbx+704], zmm27",
            "vmovdqu64 [rbx+768], zmm28", "vmovdqu64 [rbx+832], zmm29", "vmovdqu64 [rbx+896], zmm30",
            "vmovdqu64 [rbx+960], zmm31",
            "kmovw eax, k0", "mov [rbx+1024], rax", "kmovw eax, k1", "mov [rbx+1032], rax",
            "kmovw eax, k2", "mov [rbx+1040], rax", "kmovw eax, k3", "mov [rbx+1048], rax",
            "kmovw eax, k4", "mov [rbx+1056], rax", "kmovw eax, k5", "mov [rbx+1064], rax",
            "kmovw eax, k6", "mov [rbx+1072], rax", "kmovw eax, k7", "mov [rbx+1080], rax",
            "mov rsp, rbp", "pop rbp", "pop rbx",
            in("rdi") memory.as_mut_ptr(), in("rsi") between, clobber_abi("sysv64")
        );
    }
    memory
}

#[cfg(target_arch = "x86_64")]
extern "sysv64" fn nothing() {}

#[cfg(target_arch = "x86_64")]
extern "sysv64" fn clear() {
    clear_vector_registers();
}

// Runs only on a CPU with AVX-512F; elsewhere there is nothing to clear, and the output says so.
#[cfg(target_arch = "x86_64")]
#[test]
fn avx512_registers_are_cleared_too() {
    if !std::is_x86_feature_detected!("avx512f") {
        use std::io::Write;
        // Directly, so that the test harness does not swallow it.
        let _ = writeln!(
            std::io::stderr(),
            "AVX-512 registers NOT TESTED: this CPU has no AVX-512F"
        );
        return;
    }
    let filled = after_filling_avx512(nothing);
    assert!(
        filled[..128]
            .iter()
            .all(|word| *word == 0x5A5A_5A5A_5A5A_5A5A)
    );
    assert!(filled[128..].iter().all(|mask| *mask == 0x5A5A), "control");
    assert!(after_filling_avx512(clear).iter().all(|word| *word == 0));
}

/// Runs `between` with z0–z31, p0–p15 and FFR filled; returns z and p afterwards and the length of one z register in
/// bytes. FFR is the 17th p. Only with SVE.
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "sve")]
#[inline(never)]
fn after_filling_sve(between: extern "C" fn()) -> (Vec<u8>, Vec<u8>, usize) {
    // For the longest registers the architecture allows (256 and 32 bytes).
    let (mut z, mut p) = (vec![0u8; 32 * 256], vec![0u8; 17 * 32]);
    let length: usize;
    // SAFETY: SVE is enabled for this function. Writes at most the size of `z` and `p` through x19 and x20, which `between`
    // preserves and the block restores; everything else is declared as clobbered.
    unsafe {
        core::arch::asm!(
            "stp x19, x20, [sp, #-16]!", "mov x19, x0", "mov x20, x1",
            ".irp n,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31",
            "dup z\\n\\().b, #0x5a", ".endr",
            ".irp n,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15", "ptrue p\\n\\().b", ".endr", "setffr",
            "blr x2",
            ".irp n,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31",
            "str z\\n, [x19, #\\n, mul vl]", ".endr",
            ".irp n,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15", "str p\\n, [x20, #\\n, mul vl]", ".endr",
            "rdffr p0.b", "str p0, [x20, #16, mul vl]", "rdvl x0, #1", "ldp x19, x20, [sp], #16",
            inout("x0") z.as_mut_ptr() => length, in("x1") p.as_mut_ptr(), in("x2") between, clobber_abi("C")
        );
    }
    z.truncate(32 * length);
    p.truncate(17 * length / 8);
    (z, p, length)
}

// Runs only on a CPU with SVE; elsewhere there is nothing to clear, and the output says so.
#[cfg(target_arch = "aarch64")]
#[test]
fn sve_registers_are_cleared_too() {
    extern "C" fn nothing() {}
    extern "C" fn clear() {
        clear_registers();
    }
    if !std::arch::is_aarch64_feature_detected!("sve") {
        use std::io::Write;
        // Directly, so that the test harness does not swallow it.
        let _ = writeln!(
            std::io::stderr(),
            "SVE registers NOT TESTED: this CPU has no SVE"
        );
        return;
    }
    // SAFETY: SVE was just checked.
    let ((z, p, _), (mut z_after, p_after, length)) =
        unsafe { (after_filling_sve(nothing), after_filling_sve(clear)) };
    assert!(
        z.iter().all(|b| *b == 0x5a) && p.iter().all(|b| *b == 0xff),
        "control"
    );
    // The ABI gives the caller the lower 8 bytes of z8–z15 back.
    for register in 8..16 {
        z_after[register * length..][..8].fill(0);
    }
    assert!(z_after.iter().all(|b| *b == 0), "z0–z31");
    assert!(p_after.iter().all(|b| *b == 0), "p0–p15, FFR: {p_after:x?}");
}

/// Rounding modes other than the default; clearing must not reset them.
#[cfg(target_arch = "x86_64")]
#[test]
fn clearing_keeps_the_floating_point_control_words_and_an_open_x87_exception() {
    extern "sysv64" fn clear() {
        clear_registers();
    }
    let mut words = [0x0c7bu32, 0x7f80, 0, 0, 0, 0, 0];
    // SAFETY: Reads and writes only `words` through rbx, which `clear` preserves; the block restores rbx, rbp, MXCSR and
    // the x87 state. 1/0 with that exception unmasked stays pending: no waiting x87 instruction follows before `fninit`.
    unsafe {
        core::arch::asm!(
            "push rbx", "push rbp", "mov rbx, rdi", "mov rbp, rsp", "and rsp, -16",
            "stmxcsr [rbx+8]", "fninit", "fldcw [rbx]", "fld1", "fldz", "fdivp st(1), st",
            "ldmxcsr [rbx+4]", "fnstsw [rbx+12]",
            "call rsi",
            "fnstcw [rbx+16]", "fnstsw [rbx+20]", "stmxcsr [rbx+24]", "ldmxcsr [rbx+8]", "fninit",
            "mov rsp, rbp", "pop rbp", "pop rbx",
            in("rdi") words.as_mut_ptr(), in("rsi") clear as extern "sysv64" fn(), clobber_abi("sysv64")
        );
    }
    let [x87, sse, _, status, x87_after, status_after, sse_after] = words;
    assert_ne!(status & 0x84, 0, "control: no exception pending");
    assert_eq!((x87_after, status_after, sse_after), (x87, status, sse));
}
