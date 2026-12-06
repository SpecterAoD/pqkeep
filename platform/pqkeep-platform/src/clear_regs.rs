//! DE: Vektorregister nach einem sensiblen Aufruf löschen (#384). Kryptocode (AES-NI, SHA-3, Gitterverfahren) lässt
//! Schlüsselbytes in xmm/ymm bzw. v-Registern zurück; Stack und Heap ändern daran nichts. `x86_64`: `vzeroall` (AVX) oder
//! `pxor` auf xmm0–15; `aarch64`: `movi` auf v0–v31. Nicht erfasst: AVX-512 (zmm16–31, k-Register) und SVE – dort bleibt
//! ein Rest möglich. Andere Architekturen verweigern den Bau, wenn dieses Modul gebaut wird (Feature `secret-stack`);
//! die allgemeine Bauverweigerung folgt in #404.
//! EN: Clear vector registers after a sensitive call (#384). Crypto code (AES-NI, SHA-3, lattice schemes) leaves key
//! bytes in xmm/ymm or v registers; stack and heap do not affect that. `x86_64`: `vzeroall` (AVX) or `pxor` on xmm0–15;
//! `aarch64`: `movi` on v0–v31. Not covered: AVX-512 (zmm16–31, k registers) and SVE, where a remainder is possible.
//! Other architectures refuse to build when this module is compiled (feature `secret-stack`); the general build
//! refusal follows in #404.

/// DE: Ruft `asm!` mit der Vorlage und den Operanden auf und erklärt alle Vektorregister als verändert. Der Compiler
/// sichert und stellt dadurch auch die Register wieder her, die die ABI dem Aufrufer garantiert (Windows xmm6–15).
/// EN: Calls `asm!` with the template and operands and declares all vector registers as clobbered. The compiler thus also
/// saves and restores the registers the ABI guarantees to the caller (Windows xmm6–15).
#[cfg(target_arch = "x86_64")]
macro_rules! vector_asm {
    ($($tmpl:literal),+ ; [$($ops:tt)*] ; $($opts:tt)*) => {
        core::arch::asm!($($tmpl),+, $($ops)*
            out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _, out("xmm4") _, out("xmm5") _,
            out("xmm6") _, out("xmm7") _, out("xmm8") _, out("xmm9") _, out("xmm10") _, out("xmm11") _,
            out("xmm12") _, out("xmm13") _, out("xmm14") _, out("xmm15") _, $($opts)*)
    };
}

/// DE: Wie oben für aarch64 (v0–v31). EN: As above for aarch64 (v0–v31).
#[cfg(target_arch = "aarch64")]
macro_rules! vector_asm {
    ($($tmpl:literal),+ ; [$($ops:tt)*] ; $($opts:tt)*) => {
        core::arch::asm!($($tmpl),+, $($ops)*
            out("v0") _, out("v1") _, out("v2") _, out("v3") _, out("v4") _, out("v5") _, out("v6") _,
            out("v7") _, out("v8") _, out("v9") _, out("v10") _, out("v11") _, out("v12") _, out("v13") _,
            out("v14") _, out("v15") _, out("v16") _, out("v17") _, out("v18") _, out("v19") _, out("v20") _,
            out("v21") _, out("v22") _, out("v23") _, out("v24") _, out("v25") _, out("v26") _, out("v27") _,
            out("v28") _, out("v29") _, out("v30") _, out("v31") _, $($opts)*)
    };
}

/// DE: Setzt alle Vektorregister auf 0 und liefert `true`; auf anderen Architekturen baut dieses Modul nicht (#404).
/// EN: Sets all vector registers to 0 and returns `true`; on other architectures this module does not build (#404).
#[cfg(target_arch = "x86_64")]
#[inline(never)]
#[allow(clippy::must_use_candidate)] // DE/EN: Rückgabe darf ignoriert werden / result may be ignored
pub fn clear_vector_registers() -> bool {
    if std::is_x86_feature_detected!("avx") {
        // SAFETY: `vzeroall` verändert nur Vektorregister, die als verändert erklärt sind; kein Speicherzugriff.
        unsafe { vector_asm!("vzeroall"; [] ; options(nostack, nomem, preserves_flags)) };
    } else {
        clear_sse();
    }
    true
}

/// DE: Rückfall ohne AVX: `pxor` auf xmm0–15. EN: Fallback without AVX: `pxor` on xmm0–15.
#[cfg(target_arch = "x86_64")]
#[inline(never)]
fn clear_sse() {
    // SAFETY: `pxor` auf sich selbst verändert nur die als verändert erklärten Register; kein Speicherzugriff.
    unsafe {
        vector_asm!(
            "pxor xmm0, xmm0", "pxor xmm1, xmm1", "pxor xmm2, xmm2", "pxor xmm3, xmm3", "pxor xmm4, xmm4",
            "pxor xmm5, xmm5", "pxor xmm6, xmm6", "pxor xmm7, xmm7", "pxor xmm8, xmm8", "pxor xmm9, xmm9",
            "pxor xmm10, xmm10", "pxor xmm11, xmm11", "pxor xmm12, xmm12", "pxor xmm13, xmm13",
            "pxor xmm14, xmm14", "pxor xmm15, xmm15"; [] ;
            options(nostack, nomem)
        );
    }
}

/// DE: Setzt alle Vektorregister auf 0 und liefert `true`; auf anderen Architekturen baut dieses Modul nicht (#404).
/// EN: Sets all vector registers to 0 and returns `true`; on other architectures this module does not build (#404).
#[cfg(target_arch = "aarch64")]
#[inline(never)]
#[allow(clippy::must_use_candidate)] // DE/EN: Rückgabe darf ignoriert werden / result may be ignored
pub fn clear_vector_registers() -> bool {
    // SAFETY: `movi` setzt nur Vektorregister, die als verändert erklärt sind; kein Speicherzugriff.
    unsafe {
        vector_asm!(
            "movi v0.16b, #0", "movi v1.16b, #0", "movi v2.16b, #0", "movi v3.16b, #0", "movi v4.16b, #0",
            "movi v5.16b, #0", "movi v6.16b, #0", "movi v7.16b, #0", "movi v8.16b, #0", "movi v9.16b, #0",
            "movi v10.16b, #0", "movi v11.16b, #0", "movi v12.16b, #0", "movi v13.16b, #0", "movi v14.16b, #0",
            "movi v15.16b, #0", "movi v16.16b, #0", "movi v17.16b, #0", "movi v18.16b, #0", "movi v19.16b, #0",
            "movi v20.16b, #0", "movi v21.16b, #0", "movi v22.16b, #0", "movi v23.16b, #0", "movi v24.16b, #0",
            "movi v25.16b, #0", "movi v26.16b, #0", "movi v27.16b, #0", "movi v28.16b, #0", "movi v29.16b, #0",
            "movi v30.16b, #0", "movi v31.16b, #0"; [] ;
            options(nostack, nomem, preserves_flags)
        );
    };
    true
}

// DE: Nur x86_64 und aarch64 sind unterstützt (SPEC 8a Regel 1, #404); auf anderen Architekturen baut dieses Modul
//     nicht, statt ohne Registerlöschung zu laufen.
// EN: Only x86_64 and aarch64 are supported (SPEC 8a rule 1, #404); on other architectures this module does not
//     build instead of running without register clearing.
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
compile_error!(
    "pqkeep-platform: unsupported target architecture (supported: x86_64, aarch64; SPEC section 8a rule 1, #404)"
);

#[cfg(all(test, any(target_arch = "x86_64", target_arch = "aarch64")))]
#[path = "clear_regs_tests.rs"]
pub(crate) mod tests;
