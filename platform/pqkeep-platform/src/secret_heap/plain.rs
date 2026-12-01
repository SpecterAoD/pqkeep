//! DE: Rückgabetypen ohne Zeiger für den Heap-Bereich. EN: Pointer-free return types for the heap region.

/// DE: Werte, die ohne Zeiger und Besitz aus dem Bereich zurückgegeben werden dürfen. Ein `Copy`-Wert allein genügt nicht
/// (Referenzen und Rohzeiger sind `Copy`), darum eine eigene Eigenschaft nur für Zahlen, Felder und Tupel daraus.
/// EN: Values that may leave the region without pointers or ownership. `Copy` alone is not enough (references and raw
/// pointers are `Copy`), hence a trait of its own for numbers, arrays and tuples of them.
///
/// # Safety
/// DE/EN: The type must contain no pointer, reference or handle, directly or indirectly.
///
/// ```compile_fail,E0277
/// let _ = pqkeep_platform::secret_heap::scope(64, || vec![1u8]);
/// ```
///
/// ```compile_fail,E0277
/// let _ = pqkeep_platform::secret_heap::scope(64, || &[1u8, 2][..]);
/// ```
///
/// ```compile_fail,E0277
/// let _ = pqkeep_platform::secret_heap::scope(64, || Box::new(1u8));
/// ```
///
/// ```compile_fail,E0277
/// let _ = pqkeep_platform::secret_heap::scope(64, || core::ptr::null::<u8>());
/// ```
pub unsafe trait Plain: Copy + 'static {}

macro_rules! plain {
    ($($t:ty),+) => { $(
        // SAFETY: Zahl oder einfacher Wert ohne Zeiger.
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

// SAFETY: Ein Feld von zeigerfreien Werten ist zeigerfrei.
unsafe impl<T: Plain, const N: usize> Plain for [T; N] {}
// SAFETY: Ein Tupel zeigerfreier Werte ist zeigerfrei.
unsafe impl<A: Plain, B: Plain> Plain for (A, B) {}
// SAFETY: Ein Tupel zeigerfreier Werte ist zeigerfrei.
unsafe impl<A: Plain, B: Plain, C: Plain> Plain for (A, B, C) {}
