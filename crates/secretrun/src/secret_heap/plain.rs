//! Return types of a call: pointer-free, and marked as public unless they are only a yes or no.

/// Values without pointers or ownership. `Copy` alone is not enough (references and raw pointers are `Copy`), hence a
/// trait of its own for numbers and for arrays, tuples and options of them. Whether they may leave the call is decided by
/// [`Returned`].
///
/// # Safety
/// The type must contain no pointer, reference or handle, directly or indirectly.
#[diagnostic::on_unimplemented(
    message = "`{Self}` is not known to be free of pointers",
    label = "may point into memory that is gone after the call"
)]
pub unsafe trait Plain: Copy + 'static {}

/// Values that [`run`](crate::run) may return: `()`, `bool`, anything [`Plain`] inside [`Public`], and tuples and options
/// of these.
///
/// The value lands on the caller's normal stack and is not wiped. Numbers and arrays are therefore refused without the
/// mark: keys are arrays, and a number can be a part of one. Whether a [`Public`] value really is, the compiler cannot see.
#[diagnostic::on_unimplemented(
    message = "`{Self}` cannot be returned from a hardened call",
    label = "the return value of this call is not wiped",
    note = "write a secret into a `SecretBytes` created before the call",
    note = "wrap a number or an array that is not secret: `Public(value)`"
)]
pub trait Returned: Plain {}

/// Marks a value as not secret, so that it may leave the call: a length, an error code, a tag, a public key.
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
unsafe impl<T: Plain, const N: usize> Plain for [T; N] {}
// SAFETY: The mark adds nothing to the value.
unsafe impl<T: Plain> Plain for Public<T> {}
// SAFETY: `Option` adds only a tag.
unsafe impl<T: Plain> Plain for Option<T> {}
// SAFETY: A tuple of pointer-free values is pointer-free.
unsafe impl<A: Plain, B: Plain> Plain for (A, B) {}
// SAFETY: A tuple of pointer-free values is pointer-free.
unsafe impl<A: Plain, B: Plain, C: Plain> Plain for (A, B, C) {}

impl Returned for () {}
impl Returned for bool {}
impl<T: Plain> Returned for Public<T> {}
impl<T: Returned> Returned for Option<T> {}
impl<A: Returned, B: Returned> Returned for (A, B) {}
impl<A: Returned, B: Returned, C: Returned> Returned for (A, B, C) {}
