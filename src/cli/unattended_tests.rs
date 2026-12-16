#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;

use pqkeep::security::Lang;

use super::read_checked;
use crate::cli::io::code;

fn write(dir: &Path, name: &str, data: &[u8], mode: u32) -> std::path::PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, data).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
    }
    #[cfg(not(unix))]
    let _ = mode;
    path
}

fn message(path: &Path) -> String {
    let f = read_checked(path, Lang::En).err().unwrap();
    assert_eq!(f.code, code::USAGE);
    f.message
}

#[test]
fn one_line_file_is_read_and_line_end_removed() {
    let dir = tempfile::tempdir().unwrap();
    for (name, data) in [
        ("lf", &b"wort eins zwei\n"[..]),
        ("crlf", b"wort eins zwei\r\n"),
        ("none", b"wort eins zwei"),
    ] {
        let p = write(dir.path(), name, data, 0o600);
        assert_eq!(
            read_checked(&p, Lang::En).ok().unwrap().expose_str(),
            "wort eins zwei",
            "{name}"
        );
    }
}

#[test]
fn malformed_files_are_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let cases: [(&str, Vec<u8>); 4] = [
        ("two", b"a\nb\n".to_vec()),
        ("cr", b"a\rb".to_vec()),
        ("big", vec![b'a'; 4097]),
        ("utf8", vec![0xff, 0xfe, b'a']),
    ];
    for (name, data) in cases {
        let p = write(dir.path(), name, &data, 0o600);
        assert!(message(&p).contains("invalid"), "{name}");
    }
    assert!(
        message(dir.path()).contains("invalid"),
        "Ordner / directory"
    );
}

#[cfg(unix)]
#[test]
fn links_are_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let target = write(dir.path(), "echt", b"geheim\n", 0o600);
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    assert!(message(&link).contains("invalid"));
}

#[cfg(target_os = "linux")]
#[test]
fn open_permissions_are_rejected() {
    let dir = tempfile::tempdir().unwrap();
    for mode in [0o640, 0o604, 0o644, 0o660] {
        let p = write(dir.path(), &format!("m{mode:o}"), b"geheim\n", mode);
        assert!(message(&p).contains("chmod 600"), "{mode:o}");
    }
    let p = write(dir.path(), "ok400", b"geheim\n", 0o400);
    assert!(read_checked(&p, Lang::En).is_ok(), "0400");
}

/// DE: Eine FIFO ohne Schreiber darf nicht blockieren. EN: A FIFO without writer must not block.
#[cfg(unix)]
#[test]
fn fifo_is_rejected_without_blocking() {
    let dir = tempfile::tempdir().unwrap();
    let fifo = dir.path().join("fifo");
    let ok = std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .unwrap();
    assert!(ok.success());
    let (tx, rx) = std::sync::mpsc::channel();
    let path = fifo.clone();
    std::thread::spawn(move || {
        let _ = tx.send(read_checked(&path, Lang::En).err().map(|f| f.message));
    });
    let msg = rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("blockiert / blocked");
    assert!(msg.unwrap().contains("invalid"));
}

/// DE: #338 Teil 3: `open` folgt keinem Link, auch unter Windows (Reparse-Punkt); die Ablehnung ist
/// eindeutig, nicht nur ein zufälliger Systemfehler. EN: #338 part 3: `open` follows no link, on
/// Windows too (reparse point); the refusal is explicit, not an incidental OS error.
#[test]
fn open_refuses_a_link_without_following_it() {
    let dir = tempfile::tempdir().unwrap();
    let target = write(dir.path(), "fremd", b"fremde-passphrase\n", 0o600);
    let at = dir.path().join("link");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&target, &at).unwrap();
    #[cfg(windows)]
    std::os::windows::fs::symlink_file(&target, &at).unwrap();
    let err = super::open(&at).err().unwrap();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput, "{err:?}");
}

/// DE: #129: Unter Windows gilt dieselbe Strenge wie unter Linux (keine Freigabe möglich).
/// EN: #129: Windows applies the same strictness as Linux (no opt-in).
#[cfg(windows)]
#[test]
fn acl_open_to_others_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let p = write(dir.path(), "pass", b"geheim\n", 0o600);
    // DE: Positivkontrolle: geerbte Profil-ACL (Konto, SYSTEM, Administratoren). EN: Positive control.
    assert!(read_checked(&p, Lang::En).is_ok(), "inherited profile ACL");
    let out = std::process::Command::new("icacls")
        .arg(&p)
        .args(["/grant", "*S-1-5-32-545:(R)"])
        .output()
        .unwrap();
    assert!(out.status.success(), "icacls failed");
    assert!(
        read_checked(&p, Lang::En).is_err(),
        "Users:(R) must be refused"
    );
}
