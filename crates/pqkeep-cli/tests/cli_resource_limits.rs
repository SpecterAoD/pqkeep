//! Key files with the largest permitted KDF parameters under tight limits (#153): several calls at once end with a
//! message and exit code 1, change no file and leave nothing behind.
// Tests may use unwrap/expect (also in helpers); production code may not.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::io::Write;
use std::path::Path;
use std::process::{Child, Command, Stdio};

use pqkeep_cli::crypto::kdf::{MAX_ITERATIONS, MAX_MEMORY_KIB, MAX_PARALLELISM};
use pqkeep_cli::envelope::{self, Overwrite};

const CALLS: usize = 4;

/// Changes the header of the key file to the maximum; the limits decide before the wrong tag is noticed.
fn demand_the_maximum(path: &Path) {
    let mut json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    json["kdf"]["memory_kib"] = MAX_MEMORY_KIB.into();
    json["kdf"]["iterations"] = MAX_ITERATIONS.into();
    json["kdf"]["parallelism"] = MAX_PARALLELISM.into();
    std::fs::write(path, json.to_string()).unwrap();
}

fn start(limit: &str, args: &[&str], stdin: &str, dir: &Path) -> Child {
    let mut child = Command::new("prlimit")
        .args([limit, env!("CARGO_BIN_EXE_pqkeep")])
        .args(args)
        .current_dir(dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // A refused call may close its input early.
    let _ = child.stdin.take().unwrap().write_all(stdin.as_bytes());
    child
}

#[test]
fn parallel_calls_with_maximal_kdf_parameters_fail_cleanly_under_tight_limits() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("key.json");
    let (key, pass) = common::key_file(pqkeep_cli::AGE_HYBRID);
    envelope::save(&key, &path, Overwrite::No).unwrap();
    let recipient: &[&str] = &["age", "recipient", "key.json", "--passphrase-stdin"];
    let rekey: &[&str] = &[
        "--batch",
        "rekey",
        "key.json",
        "-o",
        "new.json",
        "--passphrase-stdin",
    ];
    let stdin = format!("{}\n", pass.as_ref().expose_str()).repeat(3);
    // Enough for an ordinary key file, not for the 1 GiB of the header.
    let limits = ["--memlock=536870912:536870912", "--as=805306368:805306368"];
    for limit in limits {
        let out = start(limit, recipient, &stdin, dir.path())
            .wait_with_output()
            .unwrap();
        assert!(out.status.success(), "control {limit}: {out:?}");
    }
    demand_the_maximum(&path);
    let before = std::fs::read(&path).unwrap();
    for (limit, args) in limits
        .into_iter()
        .flat_map(|l| [(l, recipient), (l, rekey)])
    {
        // All calls are started before the first one is waited for.
        let calls: Vec<_> = (0..CALLS)
            .map(|_| start(limit, args, &stdin, dir.path()))
            .collect();
        for call in calls {
            let out = call.wait_with_output().unwrap();
            let err = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.code(), Some(1), "{limit} {args:?}: {err}");
            assert!(
                err.contains("could not be locked"),
                "{limit} {args:?}: {err}"
            );
            assert!(out.stdout.is_empty(), "{limit} {args:?}");
        }
        assert_eq!(
            common::dir_names(dir.path()),
            ["key.json"],
            "{limit} {args:?}"
        );
        assert!(std::fs::read(&path).unwrap() == before);
    }
}
