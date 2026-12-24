//! Encryption only accepts regular files; a FIFO never blocks (#365).
#![allow(clippy::unwrap_used)]

use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;
use std::sync::mpsc;
use std::time::Duration;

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
