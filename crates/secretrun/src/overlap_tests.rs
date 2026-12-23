//! DE: Testhilfe: mehrere Threads halten ihren gesperrten Bereich nachweislich gleichzeitig (#456).
//! EN: Test helper: several threads provably hold their locked region at the same time (#456).
#![allow(clippy::expect_used)]

use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::time::{Duration, Instant};

/// DE: Anzahl der Threads; mehr als typische CI-Kerne, damit sich die Sperren sicher überlappen.
/// EN: Number of threads; more than typical CI cores so that the locks reliably overlap.
pub(crate) const THREADS: usize = 16;

const PATIENCE: Duration = Duration::from_secs(30);

/// DE: Zähler für Threads im gesperrten Bereich und für gescheiterte Versuche.
/// EN: Counters for threads inside the locked region and for failed attempts.
#[derive(Default)]
pub(crate) struct Overlap {
    entered: AtomicUsize,
    failed: AtomicUsize,
}

impl Overlap {
    /// DE: Im gesperrten Bereich aufrufen: wartet, bis jeder Thread drin ist oder gescheitert ist.
    /// EN: Call inside the locked region: waits until every thread is inside or has failed.
    pub(crate) fn hold(&self) {
        self.entered.fetch_add(1, SeqCst);
        let start = Instant::now();
        while self.entered.load(SeqCst) + self.failed.load(SeqCst) < THREADS
            && start.elapsed() < PATIENCE
        {
            std::thread::yield_now();
        }
    }

    /// DE: Führt `attempt` in `THREADS` Threads aus und liefert die Fehlertexte.
    /// EN: Runs `attempt` in `THREADS` threads and returns the error texts.
    pub(crate) fn run(&self, attempt: impl Fn(&Self) -> Result<(), String> + Sync) -> Vec<String> {
        let errors = std::thread::scope(|s| {
            let handles: Vec<_> = (0..THREADS)
                .map(|_| {
                    s.spawn(|| {
                        let result = attempt(self);
                        if result.is_err() {
                            self.failed.fetch_add(1, SeqCst);
                        }
                        result
                    })
                })
                .collect();
            handles
                .into_iter()
                .filter_map(|h| h.join().expect("thread").err())
                .collect::<Vec<_>>()
        });
        // DE: Messfehler = Fehlschlag: ohne Fehler müssen alle Threads gleichzeitig drin gewesen sein.
        // EN: Measurement error = failure: without errors every thread must have been inside together.
        if errors.is_empty() {
            assert_eq!(
                self.entered.load(SeqCst),
                THREADS,
                "not every thread entered"
            );
        }
        errors
    }
}
