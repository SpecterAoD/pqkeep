//! Test probe only: query the actual own pthread stack without changing it.

use std::{io, mem::MaybeUninit, ptr};

/// Address and size of the own thread stack, without VMA heuristics.
/// # Errors
/// pthread query, attribute cleanup or invalid range.
pub fn current_stack_range() -> io::Result<(usize, usize)> {
    let mut attr = MaybeUninit::<libc::pthread_attr_t>::uninit();
    // SAFETY: Own live thread; attr is correctly sized/aligned output storage and
    // pthread_getattr_np initializes it on success.
    let initialized = unsafe { libc::pthread_getattr_np(libc::pthread_self(), attr.as_mut_ptr()) };
    if initialized != 0 {
        return Err(io::Error::from_raw_os_error(initialized));
    }
    let mut start = ptr::null_mut();
    let mut bytes = 0;
    // SAFETY: attr is initialized; both disjoint output
    // pointers are valid locals and getstack only reads the attribute object.
    let queried =
        unsafe { libc::pthread_attr_getstack(attr.as_ptr(), &raw mut start, &raw mut bytes) };
    // SAFETY: Owned initialized object,
    // no references escape; destroy exactly once, including on query failure.
    let destroyed = unsafe { libc::pthread_attr_destroy(attr.as_mut_ptr()) };
    if queried != 0 || destroyed != 0 {
        return Err(io::Error::from_raw_os_error(if queried != 0 {
            queried
        } else {
            destroyed
        }));
    }
    if start.is_null() || bytes == 0 || start.addr().checked_add(bytes).is_none() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok((start.addr(), bytes))
}

#[cfg(test)]
#[path = "stack_fixture_tests.rs"]
mod tests;
