//! DE: Deterministische Advice-Ablehnung und Ressourcenfreigabe. EN: Deterministic advice denial and resource release.
#![allow(clippy::unwrap_used, clippy::panic)]

use super::{ADVICE_ADDRESS, DENY_ADVICE};
use crate::secret_stack::{SecretStackError, run, run_probed};

#[test]
fn each_rejected_advice_refuses_job_and_discards_mapping() {
    for advice in [libc::MADV_DONTDUMP, libc::MADV_WIPEONFORK] {
        std::thread::spawn(move || {
            DENY_ADVICE.with(|deny| deny.set(Some(advice)));
            let mut ran = false;
            let result = run(64, || ran = true);
            DENY_ADVICE.with(|deny| deny.set(None));
            assert!(!ran, "sensitive callback executed after advice denial");
            match result {
                Err(SecretStackError::Map(err)) => {
                    assert_eq!(err.raw_os_error(), Some(libc::EINVAL))
                }
                other => panic!("expected original advice error, got {other:?}"),
            }
            let address = ADVICE_ADDRESS.with(|address| address.get());
            assert_ne!(address, 0, "advice denial was not exercised");
            let mut resident = 0u8;
            // SAFETY: mincore checks whether the former page is still mapped; it does not dereference it.
            let mapped = unsafe { libc::mincore(address as *mut _, 4096, &raw mut resident) };
            assert_eq!(mapped, -1, "failed stack mapping was retained");
            assert_eq!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::ENOMEM)
            );
            let (_, probe) = run_probed(64, || 1).unwrap();
            assert!(probe.fresh, "rejected stack was pooled");
            assert!(probe.clean);
        })
        .join()
        .unwrap();
    }
}
