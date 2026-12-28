//! Clear the registers after a sensitive call (#384, #599). Crypto code (AES-NI, SHA-3, lattice schemes) leaves key
//! bytes in them; stack and heap do not affect that. `x86_64`: `vzeroall` (AVX) or `pxor` on xmm0–15, with AVX-512 also
//! zmm16–31 and the mask registers k0–k7, x87/MMX; `aarch64`: `movi` on v0–v31, which also zeroes the rest of z0–z31, with
//! SVE also p0–p15 and FFR. Both: the general registers that a call may change. The others hold the caller's values again
//! when the call returns. Not covered, because we have no hardware to test it: AMX, SME, APX.

/// Sets to 0 every register that a call may change; control words and flags of the floating-point units stay as they are.
#[inline(never)]
pub fn clear_registers() {
    #[cfg(target_arch = "x86_64")]
    clear_x87();
    #[cfg(target_arch = "aarch64")]
    if std::arch::is_aarch64_feature_detected!("sve") {
        // SAFETY: SVE was just checked.
        unsafe { clear_predicates() };
    }
    // After the check for SVE, which may use a vector register.
    clear_vector_registers();
    // Last: the calls above use general registers themselves.
    clear_general();
}

/// Sets the general registers to 0 that a call may change.
#[cfg(target_arch = "x86_64")]
#[inline(never)]
fn clear_general() {
    // SAFETY: Changes only registers declared as clobbered, and the arithmetic flags; no memory access.
    unsafe {
        core::arch::asm!(
            "xor eax, eax",
            "xor ecx, ecx",
            "xor edx, edx",
            "xor esi, esi",
            "xor edi, edi",
            "xor r8d, r8d",
            "xor r9d, r9d",
            "xor r10d, r10d",
            "xor r11d, r11d",
            clobber_abi("sysv64"),
            options(nostack, nomem)
        );
    }
}

/// Sets the general registers to 0 that a call may change. x30 already holds the return address of this call. A target that
/// reserves x18 does not build.
#[cfg(target_arch = "aarch64")]
#[inline(never)]
fn clear_general() {
    // SAFETY: Changes only registers declared as clobbered; no memory access.
    unsafe {
        core::arch::asm!(
            "mov x0, xzr", "mov x1, xzr", "mov x2, xzr", "mov x3, xzr", "mov x4, xzr", "mov x5, xzr",
            "mov x6, xzr", "mov x7, xzr", "mov x8, xzr", "mov x9, xzr", "mov x10, xzr", "mov x11, xzr",
            "mov x12, xzr", "mov x13, xzr", "mov x14, xzr", "mov x15, xzr", "mov x16, xzr", "mov x17, xzr",
            "mov x18, xzr",
            out("x18") _, clobber_abi("C"), options(nostack, nomem, preserves_flags)
        );
    }
}

/// Sets st0–st7 (also mm0–mm7) to 0. `emms` and `fninit` only mark them as empty and leave the content. Control, status and
/// tag word are saved and restored, so an exception the code has not handled yet stays as it is.
#[cfg(target_arch = "x86_64")]
#[inline(never)]
fn clear_x87() {
    let mut environment = [0u32; 7];
    // SAFETY: `fnstenv` writes and `fldenv` reads the 28 bytes of `environment`; x87/MMX registers are declared as
    // clobbered. After `fninit` all eight are free and exceptions masked, so the loads cannot fail.
    unsafe {
        core::arch::asm!(
            "fnstenv [{0}]", "fninit",
            "fldz", "fldz", "fldz", "fldz", "fldz", "fldz", "fldz", "fldz",
            "fldenv [{0}]",
            in(reg) environment.as_mut_ptr(), clobber_abi("sysv64"), options(nostack, preserves_flags)
        );
    }
}

/// Sets p0–p15 and FFR to 0.
///
/// # Safety
/// The CPU must have SVE.
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "sve")]
#[inline(never)]
unsafe fn clear_predicates() {
    // SAFETY: SVE by precondition; changes only registers declared as clobbered; no memory access.
    unsafe {
        core::arch::asm!(
            "pfalse p0.b",
            "pfalse p1.b",
            "pfalse p2.b",
            "pfalse p3.b",
            "pfalse p4.b",
            "pfalse p5.b",
            "pfalse p6.b",
            "pfalse p7.b",
            "pfalse p8.b",
            "pfalse p9.b",
            "pfalse p10.b",
            "pfalse p11.b",
            "pfalse p12.b",
            "pfalse p13.b",
            "pfalse p14.b",
            "pfalse p15.b",
            "wrffr p0.b",
            clobber_abi("C"),
            options(nostack, nomem, preserves_flags)
        );
    }
}

/// Calls `asm!` with the template and operands and declares all vector registers as clobbered. The compiler thus also
/// saves and restores the registers the ABI guarantees to the caller.
#[cfg(target_arch = "x86_64")]
macro_rules! vector_asm {
    ($($tmpl:literal),+ ; [$($ops:tt)*] ; $($opts:tt)*) => {
        core::arch::asm!($($tmpl),+, $($ops)*
            out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _, out("xmm4") _, out("xmm5") _,
            out("xmm6") _, out("xmm7") _, out("xmm8") _, out("xmm9") _, out("xmm10") _, out("xmm11") _,
            out("xmm12") _, out("xmm13") _, out("xmm14") _, out("xmm15") _, $($opts)*)
    };
}

/// As above for aarch64 (v0–v31).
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

/// Sets all vector registers to 0 and returns `true`; on other architectures this module does not build.
#[cfg(target_arch = "x86_64")]
#[inline(never)]
#[allow(clippy::must_use_candidate)] // result may be ignored
pub fn clear_vector_registers() -> bool {
    if std::is_x86_feature_detected!("avx") {
        // SAFETY: `vzeroall` changes only vector registers declared as clobbered; no memory access.
        unsafe { vector_asm!("vzeroall"; [] ; options(nostack, nomem, preserves_flags)) };
    } else {
        clear_sse();
    }
    if std::is_x86_feature_detected!("avx512f") {
        clear_avx512();
    }
    true
}

/// `vzeroall` reaches only registers 0–15; this clears zmm16–31 and k0–k7. Only with AVX-512F.
#[cfg(target_arch = "x86_64")]
#[inline(never)]
fn clear_avx512() {
    // SAFETY: The caller checked AVX-512F. All vector and mask registers are clobbered in the C ABI; no memory access.
    unsafe {
        core::arch::asm!(
            "vpxord zmm16, zmm16, zmm16",
            "vpxord zmm17, zmm17, zmm17",
            "vpxord zmm18, zmm18, zmm18",
            "vpxord zmm19, zmm19, zmm19",
            "vpxord zmm20, zmm20, zmm20",
            "vpxord zmm21, zmm21, zmm21",
            "vpxord zmm22, zmm22, zmm22",
            "vpxord zmm23, zmm23, zmm23",
            "vpxord zmm24, zmm24, zmm24",
            "vpxord zmm25, zmm25, zmm25",
            "vpxord zmm26, zmm26, zmm26",
            "vpxord zmm27, zmm27, zmm27",
            "vpxord zmm28, zmm28, zmm28",
            "vpxord zmm29, zmm29, zmm29",
            "vpxord zmm30, zmm30, zmm30",
            "vpxord zmm31, zmm31, zmm31",
            "kxorw k0, k0, k0",
            "kxorw k1, k1, k1",
            "kxorw k2, k2, k2",
            "kxorw k3, k3, k3",
            "kxorw k4, k4, k4",
            "kxorw k5, k5, k5",
            "kxorw k6, k6, k6",
            "kxorw k7, k7, k7",
            clobber_abi("sysv64"),
            options(nostack, nomem, preserves_flags)
        );
    }
}

/// Fallback without AVX: `pxor` on xmm0–15.
#[cfg(target_arch = "x86_64")]
#[inline(never)]
fn clear_sse() {
    // SAFETY: `pxor` with itself changes only the registers declared as clobbered; no memory access.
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

/// Sets all vector registers to 0 and returns `true`; on other architectures this module does not build.
#[cfg(target_arch = "aarch64")]
#[inline(never)]
#[allow(clippy::must_use_candidate)] // result may be ignored
pub fn clear_vector_registers() -> bool {
    // SAFETY: `movi` sets only vector registers declared as clobbered; no memory access.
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

// Only x86_64 and aarch64 are supported; on other architectures this module does not
// build instead of running without register clearing.
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
compile_error!("secretrun: unsupported target architecture (supported: x86_64, aarch64)");

#[cfg(all(test, any(target_arch = "x86_64", target_arch = "aarch64")))]
#[path = "clear_regs_tests.rs"]
pub(crate) mod tests;
