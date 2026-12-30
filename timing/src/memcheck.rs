//! Client requests of Valgrind (`valgrind.h`, `memcheck.h`). Outside Valgrind they do nothing and return 0.

const RUNNING_ON_VALGRIND: usize = 0x1001;
const MAKE_MEM_UNDEFINED: usize = 0x4d43_0001;
const GET_VBITS: usize = 0x4d43_0008;

fn request(code: usize, args: [usize; 3]) -> usize {
    let args = [code, args[0], args[1], args[2], 0, 0];
    let mut result = 0_usize;
    // SAFETY: The magic sequence changes nothing on a real CPU: the rotations add up to the full register width and
    // the last instruction keeps its register. Valgrind reads `args` and writes only the result register.
    #[cfg(target_arch = "x86_64")]
    unsafe {
        core::arch::asm!(
            "rol rdi, 3", "rol rdi, 13", "rol rdi, 61", "rol rdi, 51", "xchg rbx, rbx",
            in("rax") args.as_ptr(), inout("rdx") result, inout("rdi") 0_usize => _,
        );
    }
    // SAFETY: As above.
    #[cfg(target_arch = "aarch64")]
    unsafe {
        core::arch::asm!(
            "ror x12, x12, #3", "ror x12, x12, #13", "ror x12, x12, #51", "ror x12, x12, #61", "orr x10, x10, x10",
            in("x4") args.as_ptr(), inout("x3") result, inout("x12") 0_usize => _,
        );
    }
    result
}

/// Does the program run under Valgrind?
pub fn active() -> bool {
    request(RUNNING_ON_VALGRIND, [0; 3]) != 0
}

/// Marks a secret: every branch and address computed from it is reported.
pub fn secret(bytes: &mut [u8]) {
    // The exposed address keeps the compiler from using an earlier copy of the bytes: the `asm` block may have
    // changed them.
    let address = bytes.as_mut_ptr().expose_provenance();
    request(MAKE_MEM_UNDEFINED, [address, bytes.len(), 0]);
}

/// Like [`secret`], for memory behind a shared reference that the compiler has not seen the bytes of.
pub fn secret_at(bytes: &[u8]) {
    let address = bytes.as_ptr().expose_provenance();
    request(MAKE_MEM_UNDEFINED, [address, bytes.len(), 0]);
}

/// Says that Memcheck still treats `bytes`, a result, as computed from the secret. Without this message (or a
/// report) nothing was checked.
pub fn tracked(bytes: &[u8]) {
    let mut bits = vec![0_u8; bytes.len()];
    let (address, target) = (
        bytes.as_ptr().expose_provenance(),
        bits.as_mut_ptr().expose_provenance(),
    );
    if request(GET_VBITS, [address, target, bytes.len()]) == 1 && bits.iter().any(|b| *b != 0) {
        println!("tracked");
    }
}
