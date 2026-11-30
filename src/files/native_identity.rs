//! DE: Identitaetsabfragen aus vorab gesperrten nativen Pfaden.
//! EN: Identity queries from prelocked native paths.

use super::native_path::NativePath;
use crate::Result;
use std::path::Path;

pub(crate) fn capture(path: &Path, output: &mut pqkeep_platform::SourceMetadata) -> Result<()> {
    NativePath::from_io_path(path)?.identity_into(output)
}

#[cfg(target_os = "linux")]
pub(crate) fn capture_follow(
    path: &Path,
    output: &mut pqkeep_platform::SourceMetadata,
) -> Result<()> {
    NativePath::from_io_path(path)?.metadata_follow_into(output)
}
