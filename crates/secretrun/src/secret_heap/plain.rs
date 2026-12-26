//! Pointer-free return types for the heap region.

/// Values that may leave the region without pointers or ownership. `Copy` alone is not enough (references and raw
/// pointers are `Copy`), hence a trait of its own for numbers, and arrays, tuples and options
/// of them.
///
/// Free of pointers does not mean harmless: the value lands on the caller's normal stack and is not wiped. Return no
/// secrets, not even as an array.
///
/// # Safety
/// The type must contain no pointer, reference or handle, directly or indirectly.
pub unsafe trait Plain: Copy + 'static {}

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
// SAFETY: `Option` adds only a tag.
unsafe impl<T: Plain> Plain for Option<T> {}
// SAFETY: A tuple of pointer-free values is pointer-free.
unsafe impl<A: Plain, B: Plain> Plain for (A, B) {}
// SAFETY: A tuple of pointer-free values is pointer-free.
unsafe impl<A: Plain, B: Plain, C: Plain> Plain for (A, B, C) {}
