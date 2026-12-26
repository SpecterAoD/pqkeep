//! Failure paths of encryption and decryption (REC-007, 008, 009, 014): before publication no target
//! and no leftovers, afterwards a complete target; causes are reported, foreign files stay.
#![allow(clippy::unwrap_used)]

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use crate::age_decrypt_file;
use crate::test_support::{AgeCase, assert_no_temps, plan};
use pqkeep_container::envelope::UnlockedKey;
use pqkeep_container::test_support::faults::{Action, Failure, Plan, Point, Scope};
use pqkeep_container::test_support::named_temps_only;
use pqkeep_container::{Error, Result};

const SIZE: usize = 65_537;
const FULL: Failure = Failure::Kind(ErrorKind::StorageFull);
const DENIED: Failure = Failure::Kind(ErrorKind::PermissionDenied);
const FOREIGN_TEMP: &str = ".foreign.tmp-0000000000000000";

/// One direction on the same case; input and target differ.
struct Run {
    case: AgeCase,
    key: Option<UnlockedKey>,
    input: PathBuf,
    out: PathBuf,
}

impl Run {
    fn both(size: usize) -> [Self; 2] {
        [false, true].map(|decrypt| {
            let case = AgeCase::new(size);
            let out = if decrypt {
                case.encrypt().unwrap();
                case.root.path().join("out")
            } else {
                case.encrypted.clone()
            };
            Self {
                key: decrypt.then(|| case.unlock()),
                input: if decrypt {
                    case.encrypted.clone()
                } else {
                    case.source.clone()
                },
                out,
                case,
            }
        })
    }

    fn root(&self) -> &Path {
        self.case.root.path()
    }

    fn run(&self) -> Result<()> {
        match &self.key {
            Some(key) => age_decrypt_file(&self.input, &self.out, key),
            None => self.case.encrypt(),
        }
    }

    fn with(&self, plans: Vec<Plan>) -> (Result<()>, Vec<Point>) {
        let scope = Scope::sequence(self.root(), plans);
        let result = self.run();
        (result, scope.finish())
    }

    fn assert_complete(&self) {
        if self.key.is_some() {
            self.case.assert_plaintext(&self.out);
        } else {
            let check = tempfile::tempdir().unwrap();
            self.case.assert_valid(&check.path().join("check"));
        }
    }

    fn own_temps(&self) -> Vec<PathBuf> {
        let prefix = format!(".{}.tmp-", self.out.file_name().unwrap().to_str().unwrap());
        fs::read_dir(self.root())
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| {
                let name = path.file_name().unwrap().to_str().unwrap();
                name.starts_with(&prefix)
            })
            .collect()
    }
}

fn failures_before_publication() -> Vec<Plan> {
    let points = [
        Point::BeforeOpen,
        Point::AfterTempCreate,
        Point::BeforeFileSync,
        Point::BeforePublish,
    ];
    // Partial writes inside and behind the header.
    let writes = [0, 1, 100, 20_000, 65_536].map(|after| {
        let failure = FULL;
        plan(Point::Write, Action::Partial { after, failure })
    });
    points
        .map(|point| plan(point, Action::Fail(FULL)))
        .into_iter()
        .chain(writes)
        .collect()
}

#[test]
fn rec007_failures_before_publication_leave_nothing() {
    let _named = named_temps_only();
    for run in Run::both(SIZE) {
        let input = fs::read(&run.input).unwrap();
        for failure in failures_before_publication() {
            let point = failure.point;
            let (result, trace) = run.with(vec![failure]);
            assert_eq!(result, Err(Error::Io(ErrorKind::StorageFull)), "{point:?}");
            assert!(!trace.contains(&Point::AfterPublish), "{point:?}");
            assert!(!run.out.exists(), "{point:?}");
            assert!(fs::read(&run.input).unwrap() == input, "input changed");
            run.case.assert_no_secrets(&result.unwrap_err().to_string());
            assert_no_temps(run.root());
        }
        run.run().unwrap();
        run.assert_complete();
    }
}

#[test]
fn rec008_failures_after_publication_leave_a_complete_target() {
    let _named = named_temps_only();
    for point in [Point::AfterPublish, Point::BeforeRemoveFile] {
        for run in Run::both(SIZE) {
            let (result, _) = run.with(vec![plan(point, Action::Fail(DENIED))]);
            assert_eq!(result, Err(Error::Io(ErrorKind::PermissionDenied)));
            run.assert_complete();
            assert_no_temps(run.root());
        }
    }
}

#[test]
fn rec008_fallback_without_hard_links_publishes_or_leaves_nothing() {
    let _named = named_temps_only();
    let unsupported = Action::Fail(Failure::Kind(ErrorKind::Unsupported));
    for run in Run::both(SIZE) {
        let no_link = plan(Point::BeforeHardLink, unsupported);
        let no_rename = plan(Point::BeforeRename, Action::Fail(DENIED));
        let (result, _) = run.with(vec![no_link, no_rename]);
        assert_eq!(result, Err(Error::Io(ErrorKind::PermissionDenied)));
        assert!(!run.out.exists());
        assert_no_temps(run.root());
        let (result, trace) = run.with(vec![no_link]);
        assert_eq!(result, Ok(()));
        assert!(trace.contains(&Point::BeforeRename), "fallback not used");
        run.assert_complete();
        assert_no_temps(run.root());
    }
}

/// Only a file system without hard links leads to the rename fallback, no other failure.
#[test]
fn other_link_failures_do_not_use_the_fallback() {
    let _named = named_temps_only();
    for run in Run::both(100) {
        let (result, trace) = run.with(vec![plan(Point::BeforeHardLink, Action::Fail(DENIED))]);
        assert_eq!(result, Err(Error::Io(ErrorKind::PermissionDenied)));
        assert!(!trace.contains(&Point::BeforeRename), "fallback used");
        assert!(!run.out.exists());
        assert_no_temps(run.root());
    }
}

#[test]
fn sizes_around_the_chunk_limit_survive_the_round_trip() {
    for size in [0, 1, 65_535, 65_536, SIZE] {
        let case = AgeCase::new(size);
        case.encrypt().unwrap();
        case.assert_valid(&case.root.path().join("out"));
    }
}

#[test]
fn rec014_directory_sync_is_best_effort_after_publication() {
    for run in Run::both(SIZE) {
        let (result, trace) = run.with(vec![plan(Point::BeforeDirSync, Action::Fail(DENIED))]);
        assert_eq!(result, Ok(()));
        let at = |point| trace.iter().position(|seen| *seen == point).unwrap();
        assert!(at(Point::AfterPublish) < at(Point::BeforeDirSync));
        run.assert_complete();
    }
}

#[test]
fn rec009_cleanup_failure_keeps_the_primary_error() {
    let _named = named_temps_only();
    for run in Run::both(SIZE) {
        let foreign = run.root().join(FOREIGN_TEMP);
        fs::write(&foreign, b"foreign").unwrap();
        let (result, _) = run.with(vec![
            plan(Point::BeforeFileSync, Action::Fail(FULL)),
            plan(Point::BeforeRemoveFile, Action::Fail(DENIED)),
        ]);
        assert_eq!(result, Err(Error::Io(ErrorKind::StorageFull)));
        assert!(!run.out.exists());
        let left = run.own_temps();
        assert_eq!(left.len(), 1);
        let content = fs::read(&left[0]).unwrap();
        // The next run neither uses nor removes the leftover.
        run.run().unwrap();
        run.assert_complete();
        assert_eq!(run.own_temps(), left);
        assert!(fs::read(&left[0]).unwrap() == content, "leftover changed");
        assert_eq!(fs::read(&foreign).unwrap(), b"foreign");
    }
}

#[test]
fn late_authentication_failure_never_publishes() {
    let _named = named_temps_only();
    let [_, run] = Run::both(3 * 65_536 + 7);
    let original = fs::read(&run.input).unwrap();
    let mut tampered = original.clone();
    *tampered.last_mut().unwrap() ^= 1;
    fs::write(&run.input, &tampered).unwrap();
    let (result, trace) = run.with(vec![plan(Point::BeforeRemoveFile, Action::Fail(DENIED))]);
    assert_eq!(result, Err(Error::Decrypt));
    assert!(trace.contains(&Point::Write), "failed before any output");
    assert!(!trace.contains(&Point::BeforePublish));
    assert!(!run.out.exists());
    assert_eq!(run.own_temps().len(), 1);
    fs::write(&run.input, &original).unwrap();
    run.run().unwrap();
    run.assert_complete();
}
