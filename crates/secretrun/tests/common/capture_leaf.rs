//! Independently authored synthetic call-return instrument, not an arbitrary register scanner.

pub(super) type Operation = unsafe extern "C" fn(*const u8, *mut u8, usize);

/// The fixture decodes only into one caller-saved vector. Modes: omitted, full, partial wipe.
#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
pub(super) unsafe extern "C" fn operation(_: *const u8, _: *mut u8, _: usize) {
    core::arch::naked_asm!(
        "movdqu xmm15, [rdi]",
        "pcmpeqd xmm14, xmm14",
        "pxor xmm15, xmm14",
        "pxor xmm14, xmm14",
        "cmp rdx, 1",
        "je 2f",
        "cmp rdx, 2",
        "jne 3f",
        "psrldq xmm15, 8",
        "jmp 3f",
        "2:",
        "pxor xmm15, xmm15",
        "3:",
        "ret",
    );
}

/// Preserves the output pointer across the call; `SysV` stack is 16-byte aligned at call.
#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
pub(super) unsafe extern "C" fn capture(_: *const u8, _: *mut u8, _: usize, _: Operation) {
    core::arch::naked_asm!(
        "push rbx",
        "push r12",
        "sub rsp, 8",
        "mov rbx, rsi",
        "mov r12, rcx",
        "call r12",
        "movdqu [rbx], xmm15", // First instruction after operation return.
        "pxor xmm15, xmm15",   // Deliberate intervening clobber: delayed evidence loses the value.
        "movdqu [rbx + 16], xmm15",
        "add rsp, 8",
        "pop r12",
        "pop rbx",
        "ret",
    );
}

#[cfg(target_arch = "aarch64")]
#[unsafe(naked)]
pub(super) unsafe extern "C" fn operation(_: *const u8, _: *mut u8, _: usize) {
    core::arch::naked_asm!(
        "ldr q31, [x0]",
        "mvn v31.16b, v31.16b",
        "cmp x2, #1",
        "b.eq 2f",
        "cmp x2, #2",
        "b.ne 3f",
        "movi v30.16b, #0",
        "ext v31.16b, v31.16b, v30.16b, #8",
        "b 3f",
        "2:",
        "movi v31.16b, #0",
        "3:",
        "ret",
    );
}

/// x19/x20 and the link register are restored; SP remains aligned throughout.
#[cfg(target_arch = "aarch64")]
#[unsafe(naked)]
pub(super) unsafe extern "C" fn capture(_: *const u8, _: *mut u8, _: usize, _: Operation) {
    core::arch::naked_asm!(
        "stp x19, x20, [sp, #-32]!",
        "str x30, [sp, #16]",
        "mov x19, x1",
        "mov x20, x3",
        "blr x20",
        "str q31, [x19]", // First instruction after operation return.
        "movi v31.16b, #0",
        "str q31, [x19, #16]",
        "ldr x30, [sp, #16]",
        "ldp x19, x20, [sp], #32",
        "ret",
    );
}
