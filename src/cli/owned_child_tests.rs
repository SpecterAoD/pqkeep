#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::{OwnedChild, WaitStatus};
use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::thread::JoinHandle;
use std::time::Duration;

const DEADLINE: Duration = Duration::from_secs(30);

struct Fixture {
    child: OwnedChild,
    eof: Receiver<std::io::Result<usize>>,
    reader: JoinHandle<()>,
    pid: u32,
}

fn fixture() -> Fixture {
    let mut child = OwnedChild::new(
        Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "cli::owned_child::tests::child_entry",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let pid = child.id();
    let mut stderr = child.stderr.take().unwrap();
    let (tx, rx) = mpsc::channel();
    let (ready_tx, ready_rx) = mpsc::channel();
    let reader = std::thread::spawn(move || {
        let mut byte = [0];
        ready_tx
            .send(stderr.read_exact(&mut byte).map(|()| byte))
            .unwrap();
        let _ = tx.send(stderr.read(&mut byte));
    });
    assert_eq!(ready_rx.recv_timeout(DEADLINE).unwrap().unwrap(), *b"R");
    Fixture {
        child,
        eof: rx,
        reader,
        pid,
    }
}

fn assert_reaped(pid: u32, eof: Receiver<std::io::Result<usize>>, reader: JoinHandle<()>) {
    assert_eq!(eof.recv_timeout(DEADLINE).unwrap().unwrap(), 0);
    drop(eof);
    reader.join().unwrap();
    #[cfg(target_os = "linux")]
    assert!(matches!(
        rustix::process::waitpid(
            rustix::process::Pid::from_raw(i32::try_from(pid).unwrap()),
            rustix::process::WaitOptions::NOHANG,
        ),
        Err(rustix::io::Errno::CHILD),
    ));
    #[cfg(not(target_os = "linux"))]
    let _ = pid;
}

#[test]
#[ignore = "Own bounded subprocess fixture; run by lifecycle parent tests"]
fn child_entry() {
    std::io::stderr().write_all(b"R").unwrap();
    std::io::stderr().flush().unwrap();
    let mut command = [0];
    if std::io::stdin().read_exact(&mut command).is_ok() {
        match command[0] {
            b'E' => return,
            b'F' => std::process::exit(2),
            _ => {}
        }
    }
    // DE: EOF allein beendet das Kind nicht; Drop muss tatsächlich terminieren.
    // EN: EOF alone does not exit the child; Drop must actually terminate it.
    std::thread::sleep(Duration::from_secs(60));
    std::process::exit(3);
}

#[test]
fn early_error_terminates_and_reaps_helper() {
    let Fixture {
        child,
        eof,
        reader,
        pid,
    } = fixture();
    let fail = |mut helper: OwnedChild| -> std::io::Result<()> {
        helper
            .stdout
            .take()
            .ok_or_else(|| std::io::Error::other("missing pipe"))?;
        Ok(())
    };
    assert!(fail(child).is_err());
    assert_reaped(pid, eof, reader);
}

#[test]
fn receiver_spawn_failure_reaps_already_running_helper() {
    let Fixture {
        child,
        eof,
        reader,
        pid,
    } = fixture();
    let root = tempfile::tempdir().unwrap();
    let fail = |helper: OwnedChild| -> std::io::Result<()> {
        let _receiver = Command::new(root.path().join("absent-receiver")).spawn()?;
        drop(helper);
        Ok(())
    };
    assert!(fail(child).is_err());
    assert_reaped(pid, eof, reader);
}

#[test]
fn unwind_reaps_helper_and_receiver() {
    let helper = fixture();
    let receiver = fixture();
    let Fixture {
        child: helper_child,
        eof: helper_eof,
        reader: helper_reader,
        pid: helper_pid,
    } = helper;
    let Fixture {
        child: receiver_child,
        eof: receiver_eof,
        reader: receiver_reader,
        pid: receiver_pid,
    } = receiver;
    assert!(
        std::panic::catch_unwind(move || {
            let _helper = helper_child;
            let _receiver = receiver_child;
            std::panic::resume_unwind(Box::new("own child cleanup fixture"));
        })
        .is_err()
    );
    assert_reaped(helper_pid, helper_eof, helper_reader);
    assert_reaped(receiver_pid, receiver_eof, receiver_reader);
}

#[test]
fn already_waited_success_and_failure_are_preserved() {
    for command in *b"EF" {
        let Fixture {
            mut child,
            eof,
            reader,
            pid,
        } = fixture();
        child.stdin.take().unwrap().write_all(&[command]).unwrap();
        let started = std::time::Instant::now();
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            assert!(started.elapsed() < DEADLINE);
            std::thread::sleep(Duration::from_millis(10));
        };
        assert_eq!(status.success(), command == b'E');
        assert_eq!(child.wait().unwrap(), status);
        drop(child);
        assert_reaped(pid, eof, reader);
    }
}

fn reap(fixture: Fixture) {
    let Fixture {
        child,
        eof,
        reader,
        pid,
    } = fixture;
    drop(child);
    assert_reaped(pid, eof, reader);
}

#[test]
fn stalled_password_deadline_reaps_both_children() {
    let mut helper = fixture();
    let mut receiver = fixture();
    let started = std::time::Instant::now();
    let error = helper
        .child
        .wait_with_peer(&mut receiver.child, Duration::from_millis(30))
        .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
    assert!(started.elapsed() < DEADLINE);
    reap(helper);
    reap(receiver);
}

#[test]
fn receiver_exit_preserves_real_status_with_helper_still_open() {
    let mut helper = fixture();
    let mut receiver = fixture();
    receiver
        .child
        .stdin
        .take()
        .unwrap()
        .write_all(b"F")
        .unwrap();
    assert_eq!(
        helper
            .child
            .wait_with_peer(&mut receiver.child, DEADLINE)
            .unwrap(),
        WaitStatus::PeerExited,
    );
    assert_eq!(receiver.child.wait().unwrap().code(), Some(2));
    reap(helper);
    reap(receiver);
}

#[test]
fn helper_success_and_cancel_preserve_receiver_ownership() {
    for command in *b"EF" {
        let mut helper = fixture();
        let mut receiver = fixture();
        helper
            .child
            .stdin
            .take()
            .unwrap()
            .write_all(&[command])
            .unwrap();
        assert_eq!(
            helper
                .child
                .wait_with_peer(&mut receiver.child, DEADLINE)
                .unwrap(),
            if command == b'E' {
                WaitStatus::Success
            } else {
                WaitStatus::Failed
            },
        );
        assert!(receiver.child.try_wait().unwrap().is_none());
        reap(helper);
        reap(receiver);
    }
}

#[test]
fn standalone_wait_deadline_retains_cleanup_ownership() {
    let mut child = fixture();
    let error = child.child.wait_for(Duration::from_millis(30)).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
    reap(child);
}
