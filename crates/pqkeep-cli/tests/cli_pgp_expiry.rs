//! `pgp export --valid-days` (#649). Contents and effect of the expiry: `pqkeep-openpgp/src/pgp_expiry_tests.rs`,
//! `scripts/pgp_interop_sq.py`.
#![allow(clippy::unwrap_used)]

mod common;

fn now() -> i64 {
    let now = std::time::SystemTime::now();
    now.duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        .cast_signed()
}

#[test]
fn export_sets_an_expiry_only_within_its_range_and_shows_it() {
    let dir = tempfile::tempdir().unwrap();
    let pass = common::random_passphrase();
    let once = format!("{}\n", pass.as_ref().expose_str());
    let run = |args: &str, input: &str| {
        let args: Vec<&str> = ["pgp"].into_iter().chain(args.split(' ')).collect();
        common::pqkeep(&args, input, dir.path())
    };
    let keygen = "keygen -n Test --passphrase-stdin -o key.json";
    assert_eq!(run(keygen, &once.repeat(2)).0, 0);
    let export = "export -k key.json --passphrase-stdin -o";

    for days in ["0", "-1", "731", "4294967297", "x"] {
        let (code, _, err) = run(&format!("{export} no.asc --valid-days={days}"), &once);
        assert_eq!(code, 2, "{days}: {err}");
        assert!(!dir.path().join("no.asc").exists(), "{days}");
    }
    for (file, option, days) in [
        ("default.asc", "", 730),
        ("year.asc", " --valid-days 365", 365),
        ("longest.asc", " --valid-days 730", 730),
    ] {
        let end = || pqkeep_cli::envelope::time::format_unix(now() + days * 86_400);
        let before = end();
        let (code, out, err) = run(&format!("{export} {file}{option}"), &once);
        assert_eq!(code, 0, "{file}: {err}");
        assert!(out.contains("OpenPGP fingerprint: "), "{out}");
        let shown = out
            .lines()
            .find_map(|line| line.strip_prefix("Valid until: "));
        let shown = shown.unwrap().to_owned();
        assert!((before..=end()).contains(&shown), "{file}: {out}");
    }
}
