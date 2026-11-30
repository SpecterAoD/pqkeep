//! DE: Den kompletten leeren Ausgabe-Record vor Pfadkopie und Dateisystemeingriff sperren.
//! EN: Lock the complete empty output record before path copies and filesystem mutation.

use super::{
    ConfidentialPath, Guard, OutputFile, Path, Result, TempOutput, ensure_absent, make_temp_dir,
    new_file,
};
#[cfg(test)]
use super::{Point, checkpoint};
use crate::fsutil::temp_path;

impl TempOutput {
    pub(super) fn prepared(base: &Path, target: &Path, directory: bool) -> Result<Self> {
        let mut output = Self::empty()?;
        output.pending_identity = Some(crate::fs_identity::Identity::empty()?);
        output.target = ConfidentialPath::from_path(target)?;
        output.temp = temp_path(base)?;
        output.is_dir = directory;
        Ok(output)
    }

    /// DE: Temporärdatei, unter Linux nach Möglichkeit namenlos.
    /// EN: Temporary file, unnamed on Linux where possible.
    pub fn file(target: &Path) -> Result<(Self, OutputFile)> {
        let mut output = Self::prepared(target, target, false)?;
        ensure_absent(output.target.expose())?;
        let file = new_file(output.temp.expose())?;
        let identity = output.pending_identity.take().ok_or(crate::Error::Crypto)?;
        output.guard = Some(Guard::file(&file, identity)?);
        output.published = false;
        #[cfg(test)]
        if let Err(error) = checkpoint(output.temp.expose(), Point::AfterTempCreate) {
            drop(file);
            return Err(error.into());
        }
        Ok((output, file))
    }

    /// DE: Temporärdatei neben der Quelle für ein getrennt gewähltes Ziel.
    /// EN: Temporary file next to the source for a separately selected target.
    pub fn file_near(base: &Path, target: &Path) -> Result<(Self, OutputFile)> {
        let mut output = Self::prepared(base, target, false)?;
        ensure_absent(output.target.expose())?;
        let file = new_file(output.temp.expose())?;
        let identity = output.pending_identity.take().ok_or(crate::Error::Crypto)?;
        output.guard = Some(Guard::file(&file, identity)?);
        output.published = false;
        Ok((output, file))
    }

    /// DE: Temporärordner für ein bekanntes Ordnerziel.
    /// EN: Temporary directory for a known directory target.
    pub fn dir(target: &Path) -> Result<Self> {
        let mut output = Self::prepared(target, target, true)?;
        ensure_absent(output.target.expose())?;
        make_temp_dir(output.temp.expose())?;
        output.published = false;
        #[cfg(test)]
        checkpoint(output.temp.expose(), Point::AfterTempCreate)?;
        output.capture_directory()?;
        Ok(output)
    }

    /// DE: Arbeitsordner neben der Quelle; Zielname wird erst nach Prüfung bekannt.
    /// EN: Scratch directory next to the source; target name is known only after checking.
    pub fn scratch_dir(base: &Path) -> Result<Self> {
        let mut output = Self::prepared(base, base, true)?;
        make_temp_dir(output.temp.expose())?;
        output.published = false;
        output.capture_directory()?;
        Ok(output)
    }

    fn capture_directory(&mut self) -> Result<()> {
        let identity = self.pending_identity.take().ok_or(crate::Error::Crypto)?;
        self.guard = match Guard::dir(self.temp.expose(), identity) {
            Ok(guard) => guard,
            Err(error) => {
                // DE: Nicht als eigenes Objekt nachgewiesen: nie einen fremden Namen löschen.
                // EN: Ownership unverified: never delete a possibly foreign named object.
                self.published = true;
                return Err(error);
            }
        };
        Ok(())
    }
}
