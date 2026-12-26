//! Return types of a call: pointer-free, and arrays only when marked as public.

/// Values that may leave the region without pointers or ownership. `Copy` alone is not enough (references and raw
/// pointers are `Copy`), hence a trait of its own for numbers, [`Public`] arrays, and tuples and options of them.
///
/// Free of pointers does not mean harmless: the value lands on the caller's normal stack and is not wiped. A bare array
/// is refused because keys are arrays; whether a number or a [`Public`] array is secret, the compiler cannot see.
///
/// # Safety
/// The type must contain no pointer, reference or handle, directly or indirectly.
#[diagnostic::on_unimplemented(
    message = "`{Self}` cannot be returned from a hardened call",
    label = "the return value of this call is not wiped",
    note = "write a secret into a `SecretBytes` created before the call",
    note = "wrap an array that is not secret: `Public([..])`"
)]
pub unsafe trait Plain: Copy + 'static {}

/// Marks an array as not secret, so that it may leave the call: a tag, a public key, a hash of public data.
///
/// ```
/// # use secretrun::{Limits, Public, SecretAlloc, run};
/// # #[global_allocator]
/// # static ALLOCATOR: SecretAlloc = SecretAlloc::system();
/// let Public(tag) = run(Limits::kib(64, 64), || Public([0u8; 16]))?;
/// # assert_eq!(tag, [0; 16]);
/// # Ok::<(), secretrun::Error>(())
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Public<T>(pub T);

macro_rules! plain {
    ($($t:ty),+) => { $(
        // SAFETY: Number or simple value without pointers.
        unsafe impl Plain for $t {}
    )+ };
}
plain!(
    (),
    bool,
    char,
    u8,
    u16,
    u32,
    u64,
    u128,
    usize,
    i8,
    i16,
    i32,
    i64,
    i128,
    isize,
    f32,
    f64
);

// SAFETY: An array of pointer-free values is pointer-free.
unsafe impl<T: Plain, const N: usize> Plain for Public<[T; N]> {}
// SAFETY: `Option` adds only a tag.
unsafe impl<T: Plain> Plain for Option<T> {}
// SAFETY: A tuple of pointer-free values is pointer-free.
unsafe impl<A: Plain, B: Plain> Plain for (A, B) {}
// SAFETY: A tuple of pointer-free values is pointer-free.
unsafe impl<A: Plain, B: Plain, C: Plain> Plain for (A, B, C) {}
