//! DE: Nur im Lib-Testbinary: isolierte, explizit verbrauchte I/O-Pläne ohne Inhaltsprotokolle.
//! EN: Lib test binary only: isolated, explicitly consumed I/O plans without content logging.
#![allow(clippy::unwrap_used, clippy::panic)]

use serde::{Deserialize, Serialize};
use std::cell::RefCell;
use std::io::{self, ErrorKind, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::rc::Rc;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Point {
    BeforeOpen,
    AfterTempCreate,
    Write,
    BeforeFlush,
    BeforeFileSync,
    BeforePublish,
    AfterPublish,
    BeforeHardLink,
    BeforeRename,
    BeforeDirSync,
    BeforeRemoveFile,
    AfterFirstOperation,
    /// DE: Nach der Erfassung einer Quelle beim Durchlauf (#338 Teil 3). EN: After observing a source.
    AfterSourceObserve,
    /// DE: Quelldatei geöffnet, noch nichts gelesen (#397). EN: Source file open, nothing read yet.
    AfterSourceOpen,
}

#[derive(Clone, Copy)]
pub enum Failure {
    Kind(ErrorKind),
    Os(i32),
}

impl Failure {
    pub fn error(self) -> io::Error {
        match self {
            Self::Kind(kind) => kind.into(),
            Self::Os(code) => io::Error::from_raw_os_error(code),
        }
    }
}

#[derive(Clone, Copy)]
pub enum Action {
    Fail(Failure),
    Partial {
        after: usize,
        failure: Failure,
    },
    Short(usize),
    Interrupt,
    Zero,
    Pause,
    PauseAfter(usize),
    /// DE: Führt am Haltepunkt eine Aktion mit dessen Pfad aus (Race-Tests, #338).
    /// EN: Runs an action with the checkpoint's path (race tests, #338).
    Run(fn(&Path)),
}

#[derive(Clone, Copy)]
pub struct Plan {
    pub point: Point,
    pub occurrence: usize,
    pub action: Action,
}

pub struct State {
    root: PathBuf,
    plans: Vec<Plan>,
    index: usize,
    seen: usize,
    active: bool,
    trace: Vec<Point>,
}

pub type Shared = Rc<RefCell<State>>;

thread_local! {
    static CURRENT: RefCell<Option<Shared>> = const { RefCell::new(None) };
}

pub struct Scope(Shared);

impl Scope {
    pub fn new(root: &Path, plan: Plan) -> Self {
        Self::sequence(root, vec![plan])
    }

    pub fn sequence(root: &Path, plans: Vec<Plan>) -> Self {
        assert!(!plans.is_empty());
        assert!(root.is_absolute() && root.symlink_metadata().unwrap().is_dir());
        for plan in &plans {
            assert!(plan.occurrence > 0, "Fault occurrence / Fehlervorkommen");
            assert!(
                matches!(
                    plan.action,
                    Action::Fail(_) | Action::Pause | Action::Run(_)
                ) || plan.point == Point::Write
            );
            assert!(!matches!(plan.action, Action::Short(0)));
        }
        let state = Rc::new(RefCell::new(State {
            root: root.canonicalize().unwrap(),
            plans,
            index: 0,
            seen: 0,
            active: true,
            trace: Vec::new(),
        }));
        CURRENT.with(|current| {
            let mut slot = current.borrow_mut();
            assert!(
                slot.is_none(),
                "Nested fault plan / Verschachtelter Fehlerplan"
            );
            *slot = Some(state.clone());
        });
        Self(state)
    }

    pub fn finish(self) -> Vec<Point> {
        assert!(
            self.0.borrow().index == self.0.borrow().plans.len(),
            "Unreached fault / Fehlerpunkt nicht erreicht"
        );
        let trace = self.0.borrow().trace.clone();
        drop(self);
        trace
    }
}

impl Drop for Scope {
    fn drop(&mut self) {
        self.0.borrow_mut().active = false;
        CURRENT.with(|current| {
            let mut slot = current.borrow_mut();
            if slot.as_ref().is_some_and(|s| Rc::ptr_eq(s, &self.0)) {
                *slot = None;
            }
        });
        // DE: Beim Unwinding keine zweite Panik. EN: No second panic during unwinding.
        assert!(
            self.0.borrow().index == self.0.borrow().plans.len() || std::thread::panicking(),
            "Unused fault / Unverbrauchter Fehler"
        );
    }
}

pub fn capture(path: &Path) -> Option<Shared> {
    if !path.is_absolute() || path.components().any(|c| c == Component::ParentDir) {
        return None;
    }
    let parent = path.parent()?.canonicalize().ok()?;
    CURRENT.with(|current| {
        current
            .borrow()
            .as_ref()
            .filter(|s| parent.starts_with(&s.borrow().root))
            .cloned()
    })
}

pub fn action(state: &Shared, point: Point) -> Option<Action> {
    let mut state = state.borrow_mut();
    if !state.active {
        return None;
    }
    // DE/EN: Der öffentliche Test-Trace kann den Secret-Heap-Bereich überleben.
    secretrun::secret_heap::outside(|| state.trace.push(point));
    let plan = *state.plans.get(state.index)?;
    if plan.point != point {
        return None;
    }
    state.seen += 1;
    (state.seen >= plan.occurrence).then_some(plan.action)
}

pub fn consume(state: &Shared) {
    let mut state = state.borrow_mut();
    state.index += 1;
    state.seen = 0;
}

/// # Errors
/// The injected fault.
pub fn check_state(state: &Shared, point: Point) -> io::Result<()> {
    check_state_at(state, point, None)
}

fn check_state_at(state: &Shared, point: Point, path: Option<&Path>) -> io::Result<()> {
    match action(state, point) {
        None => Ok(()),
        Some(Action::Fail(failure)) => {
            consume(state);
            Err(failure.error())
        }
        Some(Action::Pause) => {
            consume(state);
            crate::test_support::faults::pause()
        }
        Some(Action::Run(run)) => {
            consume(state);
            run(path.unwrap());
            Ok(())
        }
        Some(_) => panic!("Invalid fault point / Ungültiger Fehlerpunkt"),
    }
}

/// # Errors
/// The injected fault.
pub fn checkpoint(path: &Path, point: Point) -> io::Result<()> {
    capture(path).map_or(Ok(()), |s| check_state_at(&s, point, Some(path)))
}

/// Sent to the parent process when a child has reached its pause point.
pub const READY: &[u8] = b"\nPQK-READY\n";

/// Reports the pause point and waits for the parent process.
///
/// # Errors
/// If the parent process is gone.
pub fn pause() -> io::Result<()> {
    let mut out = std::io::stdout().lock();
    out.write_all(READY)?;
    out.flush()?;
    drop(out);
    let mut command = [0];
    std::io::stdin().read_exact(&mut command)?;
    if command != *b"C" {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(())
}
