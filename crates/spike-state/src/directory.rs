//! Private directory creation shared by persistent state and runtime resources.

use anyhow::{Context, Result, bail};
use std::path::Path;

/// Create missing directories with private permissions; reject a non-directory leaf.
pub fn ensure_private_directory(path: &Path) -> Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) => {
            if !metadata.file_type().is_dir() {
                bail!("{} is not a directory", path.display());
            }
            return Ok(());
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).with_context(|| format!("inspect {}", path.display())),
    }

    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
        .create(path)
        .with_context(|| format!("create {}", path.display()))?;
    let metadata = std::fs::symlink_metadata(path)
        .with_context(|| format!("inspect created directory {}", path.display()))?;
    if !metadata.file_type().is_dir() {
        bail!("{} is not a directory", path.display());
    }
    Ok(())
}
