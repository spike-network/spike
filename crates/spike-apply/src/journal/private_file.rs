use std::fs::{self, DirBuilder, File, OpenOptions, Permissions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

pub(crate) fn directory(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_dir() => {}
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid private directory",
            ));
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            DirBuilder::new().recursive(true).mode(0o700).create(path)?;
        }
        Err(error) => return Err(error),
    }
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)?;
    dir.set_permissions(Permissions::from_mode(0o700))
}

pub(crate) fn sibling_write(path: &Path, data: &[u8]) -> io::Result<()> {
    let name = path.file_name().ok_or(io::ErrorKind::InvalidInput)?;
    let mut temp_name = name.to_os_string();
    temp_name.push(format!(".tmp.{}", std::process::id()));
    let temp_path = path.with_file_name(temp_name);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temp_path)?;
    let result = file
        .write_all(data)
        .and_then(|()| fs::rename(&temp_path, path));
    if result.is_err() {
        let _ = fs::remove_file(&temp_path);
    }
    result
}

pub(crate) fn durable_write(path: &Path, data: &[u8], mode: u32) -> io::Result<()> {
    durable_copy(path, data, mode)
}

pub(crate) fn durable_copy(path: &Path, source: impl io::Read, mode: u32) -> io::Result<()> {
    let parent = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    staged_copy(parent, source, mode, ".tmp")?.persist(path)?;
    File::open(parent)?.sync_all()
}

/// The caller syncs the parent after installation, so an error here always
/// means it must leave the destination alone.
pub(crate) fn create_new(path: &Path, source: impl io::Read, mode: u32) -> io::Result<()> {
    let parent = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    staged_copy(parent, source, mode, ".tmp")?.persist_noclobber(path)?;
    Ok(())
}

pub(crate) fn staged_copy(
    parent: &Path,
    mut source: impl io::Read,
    mode: u32,
    prefix: &str,
) -> io::Result<tempfile::NamedTempFile> {
    let mut temporary = tempfile::Builder::new()
        .prefix(prefix)
        .tempfile_in(parent)?;
    io::copy(&mut source, &mut temporary)?;
    temporary
        .as_file()
        .set_permissions(Permissions::from_mode(mode))?;
    temporary.as_file().sync_all()?;
    Ok(temporary)
}

pub(crate) fn remove(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_dir() => fs::remove_dir_all(path),
        Ok(_) => fs::remove_file(path),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

/// Removes a file and syncs its directory; a missing file is already removed.
pub(crate) fn unlink(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Ok(()) => File::open(path.parent().ok_or(io::ErrorKind::InvalidInput)?)?.sync_all(),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failed_rename_preserves_the_destination_and_discards_the_temp_file() {
        let root = tempfile::tempdir().unwrap();
        let destination = root.path().join("state.json");
        fs::create_dir(&destination).unwrap();
        fs::write(destination.join("mock-retain"), b"mock-state").unwrap();

        assert!(sibling_write(&destination, b"mock-next").is_err());
        assert!(destination.join("mock-retain").is_file());
        assert_eq!(fs::read_dir(root.path()).unwrap().count(), 1);
    }

    #[test]
    fn an_existing_temporary_name_cannot_truncate_the_published_state() {
        let root = tempfile::tempdir().unwrap();
        let destination = root.path().join("state.json");
        let staging = root
            .path()
            .join(format!("state.json.tmp.{}", std::process::id()));
        fs::write(&destination, b"mock-published").unwrap();
        fs::write(&staging, b"mock-other-writer").unwrap();

        let error = sibling_write(&destination, b"mock-next").unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&destination).unwrap(), b"mock-published");
        assert_eq!(fs::read(&staging).unwrap(), b"mock-other-writer");
    }
}
