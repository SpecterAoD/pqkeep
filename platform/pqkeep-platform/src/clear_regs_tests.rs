//! DE: Tests der Registerlöschung: Register füllen, auslesen (Positivkontrolle), löschen, erneut auslesen.
//! EN: Register clearing tests: fill registers, read them (positive control), clear, read again.
#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use super::clear_vector_registers;
use std::hint::black_box;

#[cfg(target_arch = "x86_64")]
pub(crate) const REGS: usize = 16;
#[cfg(target_arch = "aarch64")]
pub(crate) const REGS: usize = 32;

pub(crate) type Dump = [[u8; 16]; REGS];

/// DE: Füllt jedes Register mit einem eigenen, von Null verschiedenen Muster. EN: Fills each register with its own non-zero pattern.
#[cfg(target_arch = "x86_64")]
#[inline(never)]
pub(crate) fn fill(pattern: &[[u8; 16]; REGS]) {
    // SAFETY: Liest 16 × 16 Byte aus `pattern`; verändert nur als verändert erklärte Register.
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

/// DE: Schreibt alle Register nach `out`. EN: Writes all registers to `out`.
#[cfg(target_arch = "x86_64")]
#[inline(never)]
pub(crate) fn dump(out: &mut Dump) {
    // SAFETY: Schreibt 16 × 16 Byte in `out`; die Register bleiben unverändert.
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

/// DE: Füllt jedes Register mit einem eigenen, von Null verschiedenen Muster. EN: Fills each register with its own non-zero pattern.
#[cfg(target_arch = "aarch64")]
#[inline(never)]
pub(crate) fn fill(pattern: &[[u8; 16]; REGS]) {
    // SAFETY: Liest 32 × 16 Byte aus `pattern`; verändert nur als verändert erklärte Register.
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

/// DE: Schreibt alle Register nach `out`. EN: Writes all registers to `out`.
#[cfg(target_arch = "aarch64")]
#[inline(never)]
pub(crate) fn dump(out: &mut Dump) {
    // SAFETY: Schreibt 32 × 16 Byte in `out`; die Register bleiben unverändert.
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

/// DE: Welche Bytes von Register `r` nach dem Rücksprung aus `fill` beobachtbar sind: Die ABI verlangt, dass der Aufgerufene
/// Windows-xmm6–15 und aarch64-d8–15 wiederherstellt. Unter aarch64 lädt die Wiederherstellung ein D-Register und setzt
/// damit auch die obere Hälfte auf null; dort ist nichts mehr prüfbar. Für einen Aufrufer ändert sich dadurch nichts,
/// denn auch nach dem sensiblen Aufruf stellt die ABI genau diese Teile wieder her.
/// EN: Which bytes of register `r` are observable after `fill` returns: the ABI makes the callee restore Windows xmm6–15
/// and aarch64 d8–15. On aarch64 the restore loads a D register, which also zeroes the upper half, so nothing is
/// checkable there. For a caller nothing changes, as the ABI restores exactly these parts after the sensitive call too.
fn observable(r: usize) -> core::ops::Range<usize> {
    let callee_saved = (cfg!(all(windows, target_arch = "x86_64")) && r >= 6)
        || (cfg!(target_arch = "aarch64") && (8..16).contains(&r));
    if callee_saved { 0..0 } else { 0..16 }
}

/// DE: Setzt die nicht beobachtbaren Bytes auf 0. EN: Zeroes the non-observable bytes.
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
    // DE: Positivkontrolle: ohne sie würde ein leerer Dump den Test bestehen. EN: Positive control.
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

// DE: Der Rückfall ohne AVX läuft auf AVX-Rechnern sonst nie. EN: The non-AVX fallback would otherwise never run on AVX machines.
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
