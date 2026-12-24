//! `pqkeep inspect --json` (#85): the data of the text output as an object per
//! `docs/en/user/JSON.md`. Header data of a key file only, nothing secret.

use std::path::{Path, PathBuf};

use clap::ArgMatches;
use pqkeep::crypto::kdf::KdfParams;
use pqkeep::envelope::{self, Metadata};
use pqkeep::security::Lang;
use serde_json::{Map, Value, json};

use super::io::{CliResult, Failure, code};

fn kdf(p: &KdfParams) -> Value {
    json!({ "memory_kib": p.memory_kib, "iterations": p.iterations,
        "parallelism": p.parallelism })
}

fn metadata(m: &Metadata) -> Value {
    json!({ "name": m.name, "organization": m.organization, "company": m.company,
        "department": m.department, "account_type": m.account_type })
}

/// Header data of a key file.
fn key(path: &Path, lang: Lang) -> pqkeep::Result<Map<String, Value>> {
    let mut body = Map::new();
    let (key, warnings) = envelope::load(path, &pqkeep::KEY_ALGORITHMS)?;
    body.insert("type".into(), "key_file".into());
    body.insert("algorithm".into(), key.algorithm().id().into());
    body.insert("key_id".into(), key.key_id_hex().into());
    body.insert("created_utc".into(), key.created_utc().into());
    body.insert("metadata".into(), metadata(key.metadata()));
    body.insert("kdf".into(), kdf(&key.kdf_params()));
    let warnings: Vec<String> = warnings
        .iter()
        .map(|w| super::io::file_warning(*w, lang))
        .collect();
    body.insert("warnings".into(), warnings.into());
    Ok(body)
}

/// DE: `pqkeep inspect --json`. EN: `pqkeep inspect --json`.
pub fn run(lang: Lang, m: &ArgMatches) -> CliResult<(Map<String, Value>, u8)> {
    let path = m.get_one::<PathBuf>("file").cloned().unwrap_or_default();
    let mut body = key(&path, lang).map_err(|e| Failure::from_error(&e, lang))?;
    body.insert("file".into(), path.to_string_lossy().into());
    Ok((body, code::OK))
}
