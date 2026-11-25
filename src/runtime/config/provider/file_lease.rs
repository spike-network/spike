use std::fs::File;

/// Owns an already acquired OS file lock, including its explicit release.
pub(super) struct FileLease(File);

impl FileLease {
    pub(super) fn acquired(file: File) -> Self {
        Self(file)
    }

    pub(super) fn file(&self) -> &File {
        &self.0
    }
}

impl Drop for FileLease {
    fn drop(&mut self) {
        // A concurrent fork/exec may transiently inherit the descriptor. Close
        // alone leaves the lock held until that duplicate also closes.
        if let Err(error) = self.0.unlock() {
            tracing::warn!(%error, "failed to release provider file lease");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_does_not_wait_for_a_duplicate_descriptor_to_close() {
        let path =
            std::env::temp_dir().join(format!("spike-file-lease-{:032x}", rand::random::<u128>()));
        let file = File::create_new(&path).unwrap();
        file.try_lock().unwrap();
        let duplicate = file.try_clone().unwrap();
        let lease = FileLease::acquired(file);
        let collector = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        assert!(matches!(
            collector.try_lock(),
            Err(std::fs::TryLockError::WouldBlock)
        ));
        drop(lease);
        collector.try_lock().unwrap();
        drop(duplicate);
        drop(collector);
        std::fs::remove_file(path).unwrap();
    }
}
