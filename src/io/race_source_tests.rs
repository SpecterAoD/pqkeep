//! Races on the source (#338, #365): observed once, opened without following. A source swapped in
//! between is refused; a FIFO never blocks.
#![allow(clippy::unwrap_used)]

use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;
use std::sync::mpsc;
use std::time::Duration;

use super::source_open::{changed, observe, open_file};
use crate::Result;

const CONTENT: &[u8] = b"observed";

fn within_a_minute<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || sender.send(f()));
    receiver
        .recv_timeout(Duration::from_secs(60))
        .expect("open blocked")
}

fn mkfifo(path: &Path) {
    rustix::fs::mknodat(
        rustix::fs::CWD,
        path,
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
        0,
    )
    .unwrap();
}

/// Observes a file, lets `swap` act on its name, then opens it.
fn open_after(swap: fn(&Path)) -> Result<()> {
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("source");
    fs::write(&source, CONTENT).unwrap();
    let (_, identity, size) = observe(&source).unwrap();
    swap(&source);
    within_a_minute(move || open_file(&source, identity, size).map(drop))
}

/// Keeps the old inode alive, so its number is not reused.
fn move_away(source: &Path) {
    fs::rename(source, source.with_file_name("moved")).unwrap();
}

#[test]
fn source_swapped_after_observation_is_refused() {
    assert_eq!(open_after(|_| ()), Ok(()), "control: unchanged source");
    let same_length: fn(&Path) = |source| {
        move_away(source);
        fs::write(source, b"replaced").unwrap();
    };
    let longer: fn(&Path) = |source| fs::write(source, b"much longer than before").unwrap();
    let link: fn(&Path) = |source| {
        move_away(source);
        let secret = source.with_file_name("secret");
        fs::write(&secret, b"8 bytes!").unwrap();
        symlink(secret, source).unwrap();
    };
    let link_to_itself: fn(&Path) = |source| {
        move_away(source);
        symlink(source.with_file_name("moved"), source).unwrap();
    };
    let fifo: fn(&Path) = |source| {
        move_away(source);
        mkfifo(source);
    };
    for (name, swap) in [
        ("same length", same_length),
        ("longer", longer),
        ("link", link),
        ("link to the observed file", link_to_itself),
        ("fifo", fifo),
    ] {
        assert_eq!(open_after(swap), Err(changed()), "{name}");
    }
}

#[test]
fn encryption_refuses_links_and_fifos_as_source() {
    let root = tempfile::tempdir().unwrap();
    let file = root.path().join("file");
    fs::write(&file, CONTENT).unwrap();
    symlink(&file, root.path().join("link")).unwrap();
    mkfifo(&root.path().join("fifo"));
    let recipient = age::pq::Identity::generate().to_public().to_string();
    for (name, allowed) in [("file", true), ("link", false), ("fifo", false)] {
        let source = root.path().join(name);
        let target = root.path().join(format!("{name}.age"));
        let (out, to) = (target.clone(), recipient.clone());
        let result =
            within_a_minute(move || crate::age::age_encrypt_file(&source, &out, &[to.as_str()]));
        assert_eq!(result.is_ok(), allowed, "{name}");
        assert_eq!(target.exists(), allowed, "{name}");
    }
}
