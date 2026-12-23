//! DE: Archivordner vor dem Schreiben privater Inhalte anlegen.
//! EN: Create archive directories before writing private contents.

use std::path::Path;

use crate::Result;

pub(super) fn create_tree(root: &Path, target: &Path) -> Result<()> {
    {
        let _ = root;
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(target)?;
        Ok(())
    }
}
