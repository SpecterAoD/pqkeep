//! File access shared by all formats: opening sources without races, writing outputs through
//! temporary files, leftovers of interrupted runs.

#[cfg(test)]
mod inherit_tests;
mod leftover;
mod output;
mod output_guard;
#[cfg(test)]
mod output_tests;
#[cfg(test)]
mod probe_460_tests;
#[cfg(test)]
mod race_source_tests;
pub(crate) mod source_open;

use std::path::Path;

pub use crate::fs_policy::{allow_unprotected_target, ensure_private};
pub use crate::fsutil::OutputFile;
pub use leftover::Leftover;
pub use output::TempOutput;
pub use source_open::{Stamp, regular_file, stamped_file};

use crate::Result;

/// Probes a secret file target before input without writing or publishing data. The real output
/// checks protection again, so a change between both checks remains an error.
///
/// # Errors
/// Creating or checking the empty probe object failed.
pub fn probe_secret_file(target: &Path) -> Result<()> {
    let probe = crate::fsutil::temp_path(&target.with_file_name(".pqkeep-probe"))?;
    let (output, file) = output::TempOutput::secret_file(&probe)?;
    drop(file);
    drop(output);
    Ok(())
}
