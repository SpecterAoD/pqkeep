//! DE: Archivordner vor dem Schreiben privater Inhalte anlegen.
//! EN: Create archive directories before writing private contents.

use std::path::Path;

use crate::Result;

pub(super) fn create_tree(root: &Path, target: &Path) -> Result<()> {
    #[cfg(windows)]
    {
        use std::io::ErrorKind;
        use std::path::Component;

        use crate::fs_identity::replaced;

        let relative = target
            .strip_prefix(root)
            .map_err(|_| crate::Error::InvalidInput { field: "path" })?;
        let mut current = root.to_path_buf();
        for component in relative.components() {
            let Component::Normal(name) = component else {
                return Err(crate::Error::InvalidInput { field: "path" });
            };
            current.push(name);
            match pqkeep_platform::create_private_dir(&current) {
                Ok(()) => {}
                Err(error) if error.kind() == ErrorKind::AlreadyExists => {
                    if super::output_guard::Guard::dir(&current)?.is_none() {
                        return Err(replaced().into());
                    }
                }
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
    }
    #[cfg(not(windows))]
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
