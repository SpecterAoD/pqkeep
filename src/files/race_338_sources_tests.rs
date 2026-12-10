//! DE: #338 Teil 3 – Quellen: Typ, Länge und Identität einer Datei aus einer Messung; die in
//! `collect_many` erfasste Ordneridentität gilt auch für die Auflistung; Faktordateien folgen keinem
//! dazwischen gesetzten Link (auch unter Windows); ein Ordner unter dem Originalnamen ersetzt kein
//! dazwischen angelegtes Ziel.
//! EN: #338 part 3 – sources: type, length and identity of a file from one observation; the
//! directory identity recorded in `collect_many` also applies to the listing; factor files follow
//! no link swapped in between (on Windows too); a directory under its original name never replaces
//! a target created in between.
#![allow(clippy::unwrap_used)]

use std::fs;
use std::path::Path;

use super::walk::{self, SourceKind};
use crate::fault_fixture_tests::plan;
use crate::fault_io_tests::{Action, Point, Scope};
use crate::fs_identity::Identity;

fn changed() -> crate::Error {
    crate::Error::InvalidInput {
        field: "source_changed",
    }
}

#[cfg(unix)]
fn link(target: &Path, at: &Path) {
    std::os::unix::fs::symlink(target, at).unwrap();
}

#[cfg(windows)]
fn link(target: &Path, at: &Path) {
    // DE: Braucht Entwicklermodus oder das Symlink-Recht. EN: Needs developer mode or the privilege.
    std::os::windows::fs::symlink_file(target, at).unwrap();
}

/// DE: Konkurrierender Prozess: ersetzt `a` durch eine längere Datei. EN: Replaces `a` with a longer file.
fn replace_with_longer(path: &Path) {
    let dir = path.parent().unwrap();
    fs::rename(path, dir.join("a.alt")).unwrap();
    fs::write(
        path,
        b"deutlich laenger als vorher / much longer than before",
    )
    .unwrap();
}

#[test]
fn race_338_single_file_is_observed_once() {
    let root = tempfile::tempdir().unwrap();
    let a = root.path().join("a");
    fs::write(&a, b"kurz / short").unwrap();
    let scope = Scope::new(
        root.path(),
        plan(Point::AfterSourceObserve, Action::Run(replace_with_longer)),
    );
    let entry = walk::collect_file(&a).unwrap();
    scope.finish();
    assert!(
        matches!(entry.kind, SourceKind::File(_)),
        "Datei erwartet / file expected"
    );
    let SourceKind::File(size) = entry.kind else {
        return;
    };
    let id = entry.id.unwrap();
    let observed = [root.path().join("a.alt"), a]
        .into_iter()
        .find(|p| Identity::at(p).unwrap() == id)
        .unwrap();
    assert_eq!(
        fs::symlink_metadata(&observed).unwrap().len(),
        size,
        "Länge und Identität von verschiedenen Objekten / length and identity from different objects"
    );
}

/// DE: Konkurrierender Prozess: tauscht den Quellordner gegen einen fremden. EN: Swaps the source dir.
fn swap_source_dir(src: &Path) {
    let dir = src.parent().unwrap();
    fs::rename(src, dir.join("src.alt")).unwrap();
    fs::rename(dir.join("fremd"), src).unwrap();
}

#[test]
fn race_338_directory_identity_from_collect_many_is_used_for_listing() {
    let root = tempfile::tempdir().unwrap();
    let src = root.path().join("src");
    fs::create_dir(&src).unwrap();
    fs::write(src.join("eigen"), b"eigen / own").unwrap();
    fs::create_dir(root.path().join("fremd")).unwrap();
    fs::write(root.path().join("fremd/fremd"), b"fremd / foreign").unwrap();
    let scope = Scope::new(
        root.path(),
        plan(Point::AfterSourceObserve, Action::Run(swap_source_dir)),
    );
    let result = walk::collect_many(&[src.as_path()]);
    scope.finish();
    assert_eq!(result.err(), Some(changed()));
}

/// DE: Konkurrierender Prozess: ersetzt die Faktordatei durch einen Link auf eine fremde.
/// EN: Replaces the factor file with a link to a foreign one.
fn swap_factor_for_link(path: &Path) {
    let dir = path.parent().unwrap();
    fs::rename(path, dir.join("factor.alt")).unwrap();
    link(&dir.join("foreign"), path);
}

#[test]
fn race_338_factor_swapped_for_a_link_is_not_followed() {
    let root = tempfile::tempdir().unwrap();
    let factor = root.path().join("factor");
    crate::crypto::factor::Factor::create(&factor).unwrap();
    crate::crypto::factor::Factor::create(&root.path().join("foreign")).unwrap();
    let scope = Scope::new(
        root.path(),
        plan(Point::BeforeOpen, Action::Run(swap_factor_for_link)),
    );
    let result = crate::crypto::factor::Factor::read(&factor);
    scope.finish();
    // DE: Eigene, klare Ablehnung – nicht nur ein zufälliger Systemfehler (Windows 11 blockiert
    //     manche Links von sich aus, ältere Versionen nicht). EN: Own clear refusal – not just an
    //     incidental OS error (Windows 11 blocks some links by itself, older versions do not).
    assert_eq!(
        result.err(),
        Some(crate::Error::InvalidInput { field: "factor" }),
        "Link nicht als „keine reguläre Datei“ abgelehnt / link not refused as not a regular file"
    );
}

/// DE: Konkurrierender Prozess: legt das Ziel als leeren Ordner an. EN: Creates the target as empty dir.
fn create_foreign_target(source: &Path) {
    let name = source.file_name().unwrap();
    // DE: Linux liefert den Pfad über `/proc/self/fd/N`. EN: Linux passes the path via `/proc/self/fd/N`.
    let temp = fs::canonicalize(source.parent().unwrap()).unwrap();
    fs::create_dir(temp.parent().unwrap().join(name)).unwrap();
}

#[test]
fn race_338_directory_under_original_name_never_replaces_a_target() {
    let root = tempfile::tempdir().unwrap();
    let pass = super::race_tests::pass();
    let input = root.path().join("in");
    let tree = input.join("baum");
    fs::create_dir_all(&tree).unwrap();
    fs::write(tree.join("a"), b"inhalt / content").unwrap();
    let archive = input.join("archive.pqkf");
    // DE: Ein Ordner als oberster Eintrag (wie Mehrfachauswahl). EN: One directory as top entry.
    let params = crate::crypto::kdf::KdfParams {
        memory_kib: crate::crypto::kdf::MIN_MEMORY_KIB,
        iterations: crate::crypto::kdf::MIN_ITERATIONS,
        parallelism: 1,
    };
    let protection = super::Protection::Passphrase {
        passphrase: &pass,
        params,
    };
    super::encrypt_many(&[tree.as_path()], &archive, &protection).unwrap();
    let out = root.path().join("out");
    fs::create_dir(&out).unwrap();
    let scope = Scope::new(
        root.path(),
        plan(Point::BeforeRename, Action::Run(create_foreign_target)),
    );
    let choose = |p: &Path| Some(p.to_path_buf());
    let unlock = super::Unlock::Passphrase(pass.as_ref());
    let result = super::decrypt_original(&archive, &out, &unlock, None, &choose);
    scope.finish();
    assert!(result.is_err(), "Ziel ersetzt / target replaced");
    // DE: Der fremde Ordner bleibt leer und unberührt. EN: The foreign directory stays empty.
    assert_eq!(fs::read_dir(out.join("baum")).unwrap().count(), 0);
}
