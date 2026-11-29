//! DE: Ein gestartetes eigenes Kind bleibt bis zum Einsammeln unter Verantwortung.
//! EN: A spawned own child remains owned until it has been reaped.

use std::ops::{Deref, DerefMut};
use std::process::Child;
use std::time::{Duration, Instant};

/// DE: Beendet und sammelt das eigene Kind auch bei Fehler oder Unwind ein.
/// EN: Terminates and reaps the own child on errors and unwinding as well.
pub(super) struct OwnedChild(Child);

#[derive(Debug, PartialEq, Eq)]
pub(super) enum WaitStatus {
    Success,
    Failed,
    PeerExited,
}

impl OwnedChild {
    /// DE/EN: Pro Eingabefenster / per input window.
    pub(super) const INPUT_LIMIT: Duration = Duration::from_secs(15 * 60);

    pub(super) fn new(child: Child) -> Self {
        Self(child)
    }

    pub(super) fn wait_for(
        &mut self,
        limit: Duration,
    ) -> std::io::Result<std::process::ExitStatus> {
        let started = Instant::now();
        loop {
            if let Some(status) = self.try_wait()? {
                return Ok(status);
            }
            if started.elapsed() >= limit {
                return Err(std::io::ErrorKind::TimedOut.into());
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// DE: Kein verwaistes Eingabefenster nach Empfängerende, keine endlose Eingabe.
    /// EN: No orphaned input window after receiver exit, no unlimited input wait.
    pub(super) fn wait_with_peer(
        &mut self,
        peer: &mut Self,
        limit: Duration,
    ) -> std::io::Result<WaitStatus> {
        let started = Instant::now();
        loop {
            if let Some(status) = self.try_wait()? {
                return Ok(if status.success() {
                    WaitStatus::Success
                } else {
                    WaitStatus::Failed
                });
            }
            if peer.try_wait()?.is_some() {
                return Ok(WaitStatus::PeerExited);
            }
            if started.elapsed() >= limit {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "Passworteingabe abgelaufen / password input timed out",
                ));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Deref for OwnedChild {
    type Target = Child;

    fn deref(&self) -> &Child {
        &self.0
    }
}

impl DerefMut for OwnedChild {
    fn deref_mut(&mut self) -> &mut Child {
        &mut self.0
    }
}

impl Drop for OwnedChild {
    fn drop(&mut self) {
        // DE: Eine fehlgeschlagene Statusabfrage darf die Verantwortung nicht lösen.
        // EN: A failed status query must not release ownership of the child.
        if !matches!(self.0.try_wait(), Ok(Some(_))) {
            // DE: Eigene Pipe-Enden vor dem Warten schließen; keine fremden Prozesse.
            // EN: Close our pipe ends before waiting; never target foreign processes.
            self.0.stdin.take();
            self.0.stdout.take();
            self.0.stderr.take();
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

#[cfg(test)]
#[path = "owned_child_tests.rs"]
mod tests;
