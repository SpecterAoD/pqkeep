//! DE: Gruppenabfrage gegen `id`/`getent` abgleichen. EN: Cross-check the lookup with `id`/`getent`.
use super::own_group_is_private;

fn run(cmd: &str, args: &[&str]) -> String {
    let out = std::process::Command::new(cmd).args(args).output().unwrap();
    assert!(out.status.success(), "{cmd} {args:?}");
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

#[test]
fn private_group_matches_getent() {
    let user = run("id", &["-un"]);
    let gid = run("id", &["-g"]);
    // DE/EN: name:passwort:gid:mitglieder / name:password:gid:members
    let line = run("getent", &["group", &gid]);
    let fields: Vec<&str> = line.split(':').collect();
    let members: Vec<&str> = fields[3].split(',').filter(|m| !m.is_empty()).collect();
    let expected = fields[0] == user && members.iter().all(|m| *m == user);
    assert_eq!(own_group_is_private().unwrap(), expected, "{line}");
}
