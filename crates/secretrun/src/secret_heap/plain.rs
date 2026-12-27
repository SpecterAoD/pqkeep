//! What may cross a call. In: buffers in secret memory, everything else marked as public. Out: pointer-free values, marked
//! as public unless they are only a yes or no.

use crate::SecretWorkspace;

/// Values that [`run`](crate::run) may pass to its function: `()`, references to
/// [`SecretBytes`](crate::SecretBytes) and [`SecretWorkspace`], anything inside [`Public`], and tuples of these.
///
/// Everything else, above all a slice or a `Vec`, may be a secret in ordinary memory and is refused. Implementing the trait
/// for a type of your own states the same as [`Public`]: neither the value nor what it points to is an unprotected secret.
#[diagnostic::on_unimplemented(
    message = "`{Self}` cannot be passed into a hardened call",
    label = "may be a secret in memory that is not protected",
    note = "keep a secret in a `SecretBytes` and pass a reference to it",
    note = "wrap a value that is not secret: `Public(value)`"
)]
pub trait Input {}

impl Input for () {}
impl<T> Input for &SecretWorkspace<T> {}
impl<T> Input for &mut SecretWorkspace<T> {}
impl<T> Input for Public<T> {}

macro_rules! input_tuples {
    ($(($($t:ident),+)),+) => { $(
        impl<$($t: Input),+> Input for ($($t,)+) {}
    )+ };
}
input_tuples!(
    (A, B),
    (A, B, C),
    (A, B, C, D),
    (A, B, C, D, E),
    (A, B, C, D, E, F)
);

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

/// Marks a value as not secret, so that it may enter or leave the call: a length, a nonce, a tag, a public key, a file.
///
/// On the way in it takes any type, also a reference. What the function writes through a mutable reference in `Public`
/// lies in ordinary memory afterwards, so it must not be secret either.
///
/// ```
/// # use secretrun::{Limits, Public, SecretAlloc, run};
/// # #[global_allocator]
/// # static ALLOCATOR: SecretAlloc = SecretAlloc::system();
/// let Public(tag) = run(Limits::kib(64, 64), (), |()| Public([0u8; 16]))?;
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
