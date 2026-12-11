use crate::{Result, os, util};

/// Locks one or more memory regions in RAM.
///
/// Memory pages within the address range stay resident in RAM except in special
/// cases such as hibernation or severe memory pressure. Returns a
/// [`LockGuard`], which [`unlock`]s the affected regions when dropped.
///
/// # Parameters
///
/// - The range is `[address, address + size)`
/// - The address is rounded down to the closest page boundary.
/// - The size may not be zero.
/// - The size is rounded up to the closest page boundary, relative to the
///   address.
///
/// # Errors
///
/// - If an interaction with the underlying operating system fails, an error
///   will be returned.
/// - If size is zero,
///   [`Error::InvalidParameter`](crate::Error::InvalidParameter) will be
///   returned.
///
/// # Examples
///
/// ```
/// # fn main() -> region::Result<()> {
/// let data = [0; 100];
/// let _guard = region::lock(data.as_ptr(), data.len())?;
/// # Ok(())
/// # }
/// ```
#[inline]
pub fn lock<T>(address: *const T, size: usize) -> Result<LockGuard> {
  let (address, size) = util::round_to_page_boundaries(address, size)?;
  os::lock(address.cast(), size).map(|_| LockGuard::new(address, size))
}

/// Unlocks one or more memory regions from RAM.
///
/// Prefer [`lock`] with [`LockGuard`] when possible. This function is marked
/// `unsafe` because unlocking arbitrary pages can reverse another caller's
/// intentional locking and introduce paging hazards for critical data.
///
/// # Parameters
///
/// - The range is `[address, address + size)`
/// - The address is rounded down to the closest page boundary.
/// - The size may not be zero.
/// - The size is rounded up to the closest page boundary, relative to the
///   address.
///
/// # Errors
///
/// - If an interaction with the underlying operating system fails, an error
///   will be returned.
/// - If size is zero,
///   [`Error::InvalidParameter`](crate::Error::InvalidParameter) will be
///   returned.
///
/// # Safety
///
/// The caller must ensure the range is intentionally unlockable. On many
/// platforms, locking is tracked per page rather than per allocation, so
/// unlocking one mapping may unlock another mapping that shares the same page.
#[inline]
pub unsafe fn unlock<T>(address: *const T, size: usize) -> Result<()> {
  let (address, size) = util::round_to_page_boundaries(address, size)?;
  os::unlock(address.cast(), size)
}

/// An RAII guard for a scoped memory lock.
///
/// When this guard is dropped, the locked memory range is unlocked.
#[must_use]
pub struct LockGuard {
  address: *const (),
  size: usize,
}

impl LockGuard {
  #[inline(always)]
  fn new<T>(address: *const T, size: usize) -> Self {
    Self {
      address: address.cast(),
      size,
    }
  }
}

impl Drop for LockGuard {
  #[inline]
  fn drop(&mut self) {
    let result = os::unlock(self.address, self.size);
    if result.is_err() {
      // SAFETY: A failed unlock cannot be reported from Drop; terminate before private work resumes.
      #[cfg(unix)]
      unsafe { libc::abort() }
      // SAFETY: This process cannot continue after a failed unlock.
      #[cfg(windows)]
      unsafe { windows_sys::Win32::System::Threading::ExitProcess(1) }
    }
  }
}

unsafe impl Send for LockGuard {}
unsafe impl Sync for LockGuard {}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::tests::util::alloc_pages;
  use crate::{Protection, page};
  use core::mem;

  #[test]
  fn lock_mapped_pages_succeeds() -> Result<()> {
    let map = alloc_pages(&[Protection::READ_WRITE]);
    let _guard = lock(map.as_ptr(), page::size())?;
    Ok(())
  }

  #[test]
  fn unlock_mapped_pages_succeeds() -> Result<()> {
    let map = alloc_pages(&[Protection::READ_WRITE]);
    mem::forget(lock(map.as_ptr(), page::size())?);
    unsafe { unlock(map.as_ptr(), page::size()) }
  }

  #[cfg(target_os = "linux")]
  #[test]
  fn failed_guard_drop_aborts() {
    use std::os::unix::process::ExitStatusExt;
    use std::process::Command;
    const CHILD: &str = "PQKEEP_411_REGION_LOCK_CHILD";
    if std::env::var_os(CHILD).is_some() {
      // SAFETY: An intentional abort must not create a core dump.
      unsafe {
        let limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        assert_eq!(libc::setrlimit(libc::RLIMIT_CORE, &raw const limit), 0);
      }
      let guard = LockGuard::new(core::ptr::without_provenance::<u8>(1), page::size());
      drop(guard);
      return;
    }
    let child = Command::new(std::env::current_exe().unwrap())
      .args(["--exact", "lock::tests::failed_guard_drop_aborts"])
      .env(CHILD, "1")
      .output()
      .unwrap();
    assert!(std::string::String::from_utf8_lossy(&child.stdout).contains("running 1 test"));
    assert_eq!(child.status.signal(), Some(libc::SIGABRT));
  }

  #[cfg(windows)]
  #[test]
  fn failed_guard_drop_exits() {
    use std::process::Command;
    const CHILD: &str = "PQKEEP_411_REGION_LOCK_CHILD";
    if std::env::var_os(CHILD).is_some() {
      let guard = LockGuard::new(core::ptr::without_provenance::<u8>(1), page::size());
      drop(guard);
      return;
    }
    let child = Command::new(std::env::current_exe().unwrap())
      .args(["--exact", "lock::tests::failed_guard_drop_exits"])
      .env(CHILD, "1")
      .output()
      .unwrap();
    assert_eq!(child.status.code(), Some(1));
  }
}
