//! Own alternate signal stack during a call (#634). For a handler with `SA_ONSTACK` the kernel saves the registers on the
//! alternate stack of the thread. The program's is ordinary memory and is not wiped. It may also be in use, if a handler on
//! it calls `run`: the kernel does not notice this while the thread is on the secret stack, and would start the next handler
//! at the top again, over the first one. A thread without an alternate stack needs none: the handler then runs on the secret
//! stack.

use std::{io, ptr};

/// The alternate signal stack of the thread, unless there is none.
pub(super) fn current() -> io::Result<Option<libc::stack_t>> {
    let mut stack = libc::stack_t {
        ss_sp: ptr::null_mut(),
        ss_flags: 0,
        ss_size: 0,
    };
    // SAFETY: Only queries; `stack` is writable.
    if unsafe { libc::sigaltstack(ptr::null(), &raw mut stack) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((stack.ss_flags & libc::SS_DISABLE == 0).then_some(stack))
}

fn set(stack: &libc::stack_t) -> io::Result<()> {
    // SAFETY: The program's own stack, or one that is valid by the contract of `enter`.
    if unsafe { libc::sigaltstack(stack, ptr::null_mut()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Blocks all signals and returns which were blocked before.
fn block() -> io::Result<libc::sigset_t> {
    // SAFETY: A zeroed `sigset_t` is valid; both sets are writable.
    let (result, before) = unsafe {
        let (mut all, mut before): (libc::sigset_t, libc::sigset_t) = std::mem::zeroed();
        libc::sigfillset(&raw mut all);
        let result = libc::pthread_sigmask(libc::SIG_BLOCK, &raw const all, &raw mut before);
        (result, before)
    };
    if result != 0 {
        return Err(io::Error::from_raw_os_error(result));
    }
    Ok(before)
}

/// Another alternate signal stack for one call. No handler starts while the thread changes its stacks: signals are blocked
/// from [`new`](Self::new) to [`enter`](Self::enter), and from [`leave`](Self::leave) until this is dropped.
pub(super) struct Replaced {
    own: libc::stack_t,
    program: libc::stack_t,
    before: Option<libc::sigset_t>,
}

impl Replaced {
    /// Before the change to the secret stack. The own stack has `size` bytes from `start`.
    pub(super) fn new(start: *mut u8, size: usize, program: libc::stack_t) -> io::Result<Self> {
        // As in the program, whose handlers may rely on `SS_AUTODISARM`. `SS_ONSTACK` is only reported.
        let ss_flags = program.ss_flags & !libc::SS_ONSTACK;
        Ok(Self {
            own: libc::stack_t {
                ss_sp: start.cast(),
                ss_flags,
                ss_size: size,
            },
            program: libc::stack_t {
                ss_flags,
                ..program
            },
            before: Some(block()?),
        })
    }

    /// On the secret stack: the kernel refuses a change while the thread is on its alternate stack.
    ///
    /// # Safety
    /// The own stack must be writable, unused and valid until [`leave`](Self::leave).
    pub(super) unsafe fn enter(&mut self) -> io::Result<()> {
        set(&self.own)?;
        self.unblock();
        Ok(())
    }

    /// Still on the secret stack: puts the program's stack back. If this fails, the process ends, because the own stack
    /// is about to be wiped.
    pub(super) fn leave(&mut self) {
        let Ok(before) = block() else {
            std::process::abort();
        };
        self.before = Some(before);
        if set(&self.program).is_err() {
            std::process::abort();
        }
    }

    fn unblock(&mut self) {
        if let Some(before) = self.before.take() {
            // SAFETY: The set comes from the kernel; cannot fail with these arguments.
            unsafe { libc::pthread_sigmask(libc::SIG_SETMASK, &raw const before, ptr::null_mut()) };
        }
    }
}

impl Drop for Replaced {
    fn drop(&mut self) {
        self.unblock();
    }
}

#[cfg(test)]
#[path = "signal_stack_linux_tests.rs"]
mod tests;
