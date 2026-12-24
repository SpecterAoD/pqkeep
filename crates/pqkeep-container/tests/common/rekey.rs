//! Isolated rekey fixture with runtime-only secrets; the root crate's tests include this file too.
// Boolean comparisons avoid secret/container dumps on assertion failures.
#![allow(clippy::unwrap_used, clippy::manual_assert_eq)]

use std::path::PathBuf;

use pqkeep_container::Error;
use pqkeep_container::crypto::KeyAlgorithm;
use pqkeep_container::envelope::{self, KeyFile, Metadata, Overwrite, RekeyOptions};
use pqkeep_container::passphrase::NewPassphrase;
use pqkeep_container::test_support::fixture::min_params;

pub struct Fixture<P> {
    pub root: tempfile::TempDir,
    pub old: P,
    pub new: P,
    pub key: KeyFile,
    pub source: PathBuf,
    pub output: PathBuf,
    pub backup: PathBuf,
}

impl<P: NewPassphrase> Fixture<P> {
    pub fn new(algorithm: KeyAlgorithm, old: P, new: P) -> Self {
        let root = tempfile::tempdir().unwrap();
        let source = root.path().join("key.json");
        let output = root.path().join("new.json");
        let backup = root.path().join("backup.json");
        let meta = Metadata {
            name: "Rekey test".into(),
            organization: Some("Test".into()),
            ..Metadata::default()
        };
        let key = KeyFile::generate(&old, algorithm, &meta, &min_params()).unwrap();
        envelope::save(&key, &source, Overwrite::No).unwrap();
        Self {
            root,
            old,
            new,
            key,
            source,
            output,
            backup,
        }
    }

    pub fn options(&self, in_place: bool) -> RekeyOptions<'_> {
        let mut options = RekeyOptions::new(if in_place { &self.source } else { &self.output });
        options.backup = Some(&self.backup);
        options.overwrite = if in_place {
            Overwrite::Yes
        } else {
            Overwrite::No
        };
        options
    }

    pub fn assert_identity(&self, changed: &KeyFile) {
        assert_eq!(changed.algorithm(), self.key.algorithm());
        assert_eq!(changed.key_id(), self.key.key_id());
        assert_eq!(changed.created_utc(), self.key.created_utc());
        assert_eq!(changed.metadata(), self.key.metadata());
        assert_eq!(changed.public_key(), self.key.public_key());
        let before = self.key.unlock(self.old.passphrase()).unwrap();
        let after = changed.unlock(self.new.passphrase()).unwrap();
        assert!(
            before.secret().expose() == after.secret().expose(),
            "Secret changed / Geheimnis verändert"
        );
        assert!(matches!(
            changed.unlock(self.old.passphrase()),
            Err(Error::Decrypt)
        ));
    }
    /// Rekeying in memory keeps key and identity, uses fresh randomness and leaves the original alone.
    pub fn assert_rekey_keeps_identity(&self, known: &[KeyAlgorithm]) {
        let before = self.key.to_json().unwrap();
        let changed = self
            .key
            .rekey(self.old.passphrase(), &self.new, None)
            .unwrap();
        self.assert_identity(&changed);
        assert_eq!(changed.kdf_params(), self.key.kdf_params());
        let old: serde_json::Value = serde_json::from_str(&before).unwrap();
        let new: serde_json::Value = serde_json::from_str(&changed.to_json().unwrap()).unwrap();
        assert!(old["kdf"]["salt"] != new["kdf"]["salt"]);
        assert!(old["cipher"]["nonce"] != new["cipher"]["nonce"]);
        assert!(self.key.to_json().unwrap() == before);
        self.assert_identity(&KeyFile::from_json(&changed.to_json().unwrap(), known).unwrap());
    }
}
