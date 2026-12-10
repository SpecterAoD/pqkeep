#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::stamp;

#[test]
fn stamp_is_utc_date_and_time() {
    assert_eq!(stamp(0), "1970-01-01_0000Z");
    assert_eq!(stamp(951_868_800), "2000-03-01_0000Z");
    assert_eq!(stamp(1_709_251_140), "2024-02-29_2359Z");
    assert_eq!(stamp(1_794_319_679), "2026-11-10_1407Z");
}

/// DE: #338 Teil 4: Ein Link am Sicherungsnamen wird nie verfolgt. EN: #338 part 4: a link at the
/// backup name is never followed.
#[test]
fn backup_never_follows_a_link() {
    use std::time::{SystemTime, UNIX_EPOCH};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("uca.xml");
    std::fs::write(&path, b"<actions/>").unwrap();
    let outside = dir.path().join("draussen");
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    // DE/EN: aktuelle und nächste Minute / current and next minute
    for secs in [now, now + 60] {
        let name = format!("uca.xml.pqkeep-bak_{}", super::stamp(secs));
        let _ = std::os::unix::fs::symlink(&outside, dir.path().join(name));
    }
    let texts = crate::cli::integrate_text::integrate_texts(pqkeep::security::Lang::En);
    super::save(texts, &path, "<actions><neu/></actions>", true).unwrap();
    assert!(
        !outside.exists(),
        "Sicherung über Link geschrieben / backup written via link"
    );
    assert_eq!(std::fs::read(&path).unwrap(), b"<actions><neu/></actions>");
}
