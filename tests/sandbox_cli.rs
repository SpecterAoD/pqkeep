//! Sandbox profile `Cli` (Linux only). Every probe runs in its own child process (this test program
//! restarts itself with `PQK_SANDBOX_CLI_PROBE=<name>`) because the sandbox is irreversible.
//! Permitted things (read the source, create/rename/delete files in the target directory, threads,
//! Argon2, randomness) work; everything else (other files, network, starting programs) fails or
//! kills the process.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use pqkeep::crypto::{kdf, rng};
use pqkeep::hardening::sandbox::{self, CliAccess, Profile};

const ENV: &str = "PQK_SANDBOX_CLI_PROBE";
const SIGSYS: i32 = 31;

/// DE: Einstieg im Kindprozess. EN: Entry point in the child process.
#[test]
fn zz_probe_entry() {
    let Ok(probe) = std::env::var(ENV) else {
        return;
    };
    let root = PathBuf::from(std::env::var("PQK_PROBE_DIR").unwrap());
    let access = CliAccess {
        read: vec![root.join("quelle.txt")],
        write_dirs: vec![root.join("ziel")],
    };
    let report = sandbox::apply(&Profile::Cli(access)).unwrap();
    println!("LANDLOCK={}", report.landlock.as_str());
    println!("SECCOMP={}", report.seccomp.as_str());
    println!("RESULT={}", run_probe(&probe, &root));
    std::process::exit(0);
}

fn ok_or_err<T, E>(r: &Result<T, E>) -> &'static str {
    if r.is_ok() { "ok" } else { "err" }
}

fn run_probe(probe: &str, root: &Path) -> &'static str {
    let ziel = root.join("ziel");
    match probe {
        "read_source" => ok_or_err(&std::fs::read(root.join("quelle.txt"))),
        "read_other" => ok_or_err(&std::fs::read(root.join("fremd.txt"))),
        "write_target" => {
            let file = ziel.join("neu.txt");
            let steps = std::fs::write(&file, b"x")
                .and_then(|()| std::fs::hard_link(&file, ziel.join("link.txt")))
                .and_then(|()| std::fs::rename(ziel.join("link.txt"), ziel.join("umbenannt.txt")))
                .and_then(|()| std::fs::remove_file(ziel.join("umbenannt.txt")))
                .and_then(|()| std::fs::File::open(&file)?.sync_all());
            ok_or_err(&steps)
        }
        "write_outside" => ok_or_err(&std::fs::write(root.join("aussen.txt"), b"x")),
        "mkdir_outside" => ok_or_err(&std::fs::create_dir(root.join("ordner"))),
        "mkdir_target" => ok_or_err(&std::fs::create_dir(ziel.join("ordner"))),
        "rmdir_target" => ok_or_err(&std::fs::remove_dir(ziel.join("leer"))),
        "symlink_target" => ok_or_err(&std::os::unix::fs::symlink("/etc", ziel.join("s"))),
        "xattr_target" => ok_or_err(
            &std::fs::File::open(&ziel)
                .and_then(|f| Ok(rustix::fs::fgetxattr_query(&f, "user.pqkeep")?)),
        ),
        "xattr_other_path" => ok_or_err(&rustix::fs::getxattr_query(
            root.join("fremd.txt"),
            "user.pqkeep",
        )),
        "xattr_other_fd" => ok_or_err(
            &std::fs::File::open(root.join("fremd.txt"))
                .and_then(|f| Ok(rustix::fs::fgetxattr_query(&f, "user.pqkeep")?)),
        ),
        "tcp_connect" => ok_or_err(&std::net::TcpStream::connect("127.0.0.1:9")),
        "tcp_listen" => ok_or_err(&std::net::TcpListener::bind("127.0.0.1:0")),
        "socketpair" => ok_or_err(&std::os::unix::net::UnixStream::pair()),
        "spawn" => ok_or_err(&Command::new("/bin/true").status()),
        "threads_kdf_rng" => {
            let worker = std::thread::spawn(|| {
                let salt = rng::array::<16>().unwrap();
                kdf::derive(b"probe", &salt, &common::min_params()).is_ok()
            });
            if worker.join().unwrap() { "ok" } else { "err" }
        }
        "exec" => {
            let _err = Command::new("/bin/true").exec();
            "err"
        }
        _ => "unknown",
    }
}

fn probe(name: &str) -> (Output, PathBuf, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("quelle.txt"), b"quelle").unwrap();
    std::fs::write(dir.path().join("fremd.txt"), b"geheim").unwrap();
    std::fs::create_dir_all(dir.path().join("ziel/leer")).unwrap();
    for path in [dir.path().join("fremd.txt"), dir.path().join("ziel")] {
        rustix::fs::setxattr(&path, "user.pqkeep", b"x", rustix::fs::XattrFlags::empty())
            .expect("file system for tests must support user xattrs");
    }
    let out = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "zz_probe_entry",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(ENV, name)
        .env("PQK_PROBE_DIR", dir.path())
        .output()
        .unwrap();
    (out, dir.path().to_path_buf(), dir)
}

fn result(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn landlock_active(out: &Output) -> bool {
    !result(out).contains("LANDLOCK=unsupported")
}

#[test]
fn permitted_paths_work() {
    for name in ["read_source", "write_target"] {
        let (out, root, _dir) = probe(name);
        assert!(
            result(&out).contains("RESULT=ok"),
            "{name}: {}",
            result(&out)
        );
        if name == "write_target" {
            assert!(root.join("ziel/neu.txt").exists());
        }
    }
}

#[test]
fn allowed_work_runs_inside_the_sandbox() {
    let (out, _, _dir) = probe("threads_kdf_rng");
    let text = result(&out);
    assert!(text.contains("SECCOMP=full"), "{text}");
    assert!(text.contains("RESULT=ok"), "{text}");
}

#[test]
fn other_paths_are_denied() {
    for name in [
        "read_other",
        "write_outside",
        "mkdir_outside",
        "mkdir_target",
        "rmdir_target",
        "symlink_target",
    ] {
        let (out, root, _dir) = probe(name);
        if !landlock_active(&out) && name != "symlink_target" {
            eprintln!("Landlock nicht verfügbar – {name} übersprungen / skipped");
            continue;
        }
        assert!(
            result(&out).contains("RESULT=err"),
            "{name}: {}",
            result(&out)
        );
        assert!(!root.join("aussen.txt").exists());
        assert!(!root.join("ordner").exists());
        assert!(!root.join("ziel/ordner").exists());
        assert!(root.join("ziel/leer").exists());
        assert!(!root.join("ziel/s").exists());
    }
}

#[test]
fn network_and_exec_kill_the_process() {
    for name in ["tcp_connect", "tcp_listen", "socketpair", "exec"] {
        let (out, _, _dir) = probe(name);
        assert_eq!(
            out.status.signal(),
            Some(SIGSYS),
            "{name}: {}",
            result(&out)
        );
    }
}

#[test]
fn starting_a_child_process_is_refused() {
    let (out, _, _dir) = probe("spawn");
    let killed = out.status.signal() == Some(SIGSYS);
    let failed = result(&out).contains("RESULT=err");
    assert!(killed || failed, "{:?} {}", out.status, result(&out));
}

#[test]
fn missing_path_is_an_error_not_a_silent_gap() {
    let dir = tempfile::tempdir().unwrap();
    // DE: Im Kindprozess prüfen, damit dieser Testprozess frei bleibt.
    // EN: Check in a child process so this test process stays unrestricted.
    let out = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "zz_missing_entry",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("PQK_SANDBOX_MISSING", dir.path().join("fehlt"))
        .output()
        .unwrap();
    assert!(result(&out).contains("MISSING=err"), "{}", result(&out));
}

/// DE: Einstieg für den Test mit fehlendem Pfad. EN: Entry for the missing-path test.
#[test]
fn zz_missing_entry() {
    let Ok(path) = std::env::var("PQK_SANDBOX_MISSING") else {
        return;
    };
    let access = CliAccess {
        read: vec![PathBuf::from(path)],
        write_dirs: Vec::new(),
    };
    let r = sandbox::apply(&Profile::Cli(access));
    println!("MISSING={}", if r.is_ok() { "ok" } else { "err" });
    std::process::exit(0);
}

/// DE: #338: Erweiterte Attribute nur von Ordnern, die die Sandbox öffnen lässt – nicht von Dateien
/// außerhalb der Freigaben, weder über den Pfad noch über das Öffnen.
/// EN: #338: extended attributes only of directories the sandbox lets us open – not of files
/// outside the permitted paths, neither by path nor by opening.
#[test]
fn extended_attributes_only_inside_permitted_paths() {
    let (out, _, _dir) = probe("xattr_target");
    assert!(
        result(&out).contains("RESULT=ok"),
        "xattr_target: {}",
        result(&out)
    );
    for name in ["xattr_other_path", "xattr_other_fd"] {
        let (out, _, _dir) = probe(name);
        // DE: Ohne Landlock darf die Datei geöffnet werden; nur seccomp (Pfad) muss weiter sperren.
        // EN: Without Landlock the file may be opened; only seccomp (path) must still deny.
        if name == "xattr_other_fd" && !landlock_active(&out) {
            eprintln!("Landlock nicht verfügbar – {name} übersprungen / skipped");
            continue;
        }
        let denied = result(&out).contains("RESULT=err") || out.status.signal() == Some(SIGSYS);
        assert!(denied, "{name}: {} {:?}", result(&out), out.status);
    }
}
