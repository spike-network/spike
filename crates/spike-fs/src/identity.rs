//! Physical file identities that hosts and transactions compare.

use std::path::Path;

/// Physical identity bound into configuration transactions, following symlinks:
/// `[st_dev, st_ino]` on Unix and `[volume serial, file index]` on Windows.
/// Hosts that record published files must compute the same pair.
pub fn path_identity(path: &Path) -> std::io::Result<Option<[u64; 2]>> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let metadata = std::fs::metadata(path)?;
        Ok(Some([metadata.dev(), metadata.ino()]))
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS;
        // Attribute-only access opens directories and files held open by editors.
        let file = std::fs::OpenOptions::new()
            .access_mode(0)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(path)?;
        file_identity(&file)
    }
    #[cfg(not(any(unix, windows)))]
    {
        std::fs::metadata(path).map(|_| None)
    }
}

/// Identity of an open file; see [`path_identity`].
pub fn file_identity(file: &std::fs::File) -> std::io::Result<Option<[u64; 2]>> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let metadata = file.metadata()?;
        Ok(Some([metadata.dev(), metadata.ino()]))
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
        };
        let mut information = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: the handle is owned by `file` and the output is a valid struct.
        let status = unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut information) };
        if status == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(Some([
            u64::from(information.dwVolumeSerialNumber),
            (u64::from(information.nFileIndexHigh) << 32) | u64::from(information.nFileIndexLow),
        ]))
    }
    #[cfg(not(any(unix, windows)))]
    {
        file.metadata().map(|_| None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "spike-file-identity-{}-{}",
                std::process::id(),
                rand::random::<u64>()
            ));
            std::fs::create_dir(&path).unwrap();
            Self(path)
        }
        fn write(&self, name: &str) -> PathBuf {
            let path = self.0.join(name);
            std::fs::write(&path, "[General]\n").unwrap();
            path
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn identities_follow_files_across_links_and_change_on_replacement() {
        let fixture = Fixture::new();
        let original = fixture.write("Original.conf");
        let alias = fixture.0.join("Alias.conf");
        std::fs::hard_link(&original, &alias).unwrap();
        let identity = path_identity(&original).unwrap().unwrap();
        assert_eq!(path_identity(&alias).unwrap(), Some(identity));
        let opened = std::fs::File::open(&original).unwrap();
        assert_eq!(file_identity(&opened).unwrap(), Some(identity));
        drop(opened);
        let directory = path_identity(&fixture.0).unwrap().unwrap();
        assert_ne!(directory, identity);
        let replacement = fixture.write("Replacement.conf");
        std::fs::rename(&replacement, &original).unwrap();
        assert_ne!(path_identity(&original).unwrap(), Some(identity));
        assert_eq!(path_identity(&alias).unwrap(), Some(identity));
        assert!(path_identity(&fixture.0.join("Missing.conf")).is_err());
    }
}
