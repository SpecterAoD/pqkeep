//! Container format (specification section 4): JSON with magic and version, plaintext metadata
//! (authenticated via AAD, **not encrypted**), public key and the passphrase-protected secret.
//! Format docs: `docs/en/reference/FORMAT.md`.

mod encoding;
mod format;
pub mod io;
mod keyfile;
mod keyfile_rekey;
mod metadata;
mod parse;
mod rekey;
mod rekey_paths;
pub mod time;

pub use encoding::hex_encode;
pub use format::{FORMAT_VERSION, MAGIC};
pub use io::{FileWarning, Overwrite, load, read_limited, save, write_atomic};
pub use keyfile::{KEY_ID_LEN, KeyFile, MAX_FILE_BYTES, UnlockedKey};
pub use metadata::{MAX_ACCOUNT_TYPE_CHARS, MAX_FIELD_CHARS, Metadata};
pub use rekey::{RekeyFile, RekeyOptions};
