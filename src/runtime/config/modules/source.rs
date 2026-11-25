use super::read_module_text;
use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};
use std::io::Write;
use std::path::{Path, PathBuf};

pub(crate) fn module_source_digest(text: &str) -> String {
    hex::encode(Sha256::digest(text.as_bytes()))
}

pub(crate) struct LocalModuleSourceStage {
    path: PathBuf,
    temporary: PathBuf,
    original: Option<String>,
    updated: String,
    committed: bool,
}

impl LocalModuleSourceStage {
    pub(crate) fn prepare(
        path: &Path,
        content: &str,
        expected: Option<&str>,
        create: bool,
    ) -> Result<Self> {
        ensure!(
            !content.is_empty() && content.len() <= super::MAX_MODULE_BYTES,
            "module source is empty or exceeds the size limit"
        );
        let original = if create {
            ensure!(
                expected.is_none(),
                "new module source cannot have an expected fingerprint"
            );
            ensure!(
                std::fs::symlink_metadata(path)
                    .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound),
                "module source already exists"
            );
            None
        } else {
            let text = read_module_text(path, super::MAX_MODULE_BYTES)?;
            ensure!(
                expected.is_some_and(|expected| expected == module_source_digest(&text)),
                "module source changed before editing"
            );
            Some(text)
        };
        let parent = path.parent().context("module directory is unavailable")?;
        let temporary = parent.join(format!(
            ".spike-module-source-{}-{:016x}.tmp",
            std::process::id(),
            rand::random::<u64>()
        ));
        let stage = Self {
            path: path.to_owned(),
            temporary,
            original,
            updated: content.to_owned(),
            committed: false,
        };
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&stage.temporary)?;
        file.write_all(content.as_bytes())?;
        if stage.original.is_some() {
            file.set_permissions(std::fs::metadata(path)?.permissions())?;
        }
        file.sync_all()?;
        Ok(stage)
    }

    pub(crate) fn commit(&mut self) -> Result<()> {
        if let Some(original) = &self.original {
            ensure!(
                read_module_text(&self.path, super::MAX_MODULE_BYTES)? == *original,
                "module source changed before commit"
            );
            std::fs::rename(&self.temporary, &self.path)?;
        } else {
            // Linking a staged file publishes it atomically without overwriting a concurrent import.
            std::fs::hard_link(&self.temporary, &self.path)?;
        }
        self.committed = true;
        sync_parent(&self.path)?;
        Ok(())
    }

    pub(crate) fn rollback(&mut self) -> Result<()> {
        if !self.committed {
            return Ok(());
        }
        self.validate_updated()?;
        if let Some(original) = &self.original {
            let mut restore = Self::prepare(
                &self.path,
                original,
                Some(&module_source_digest(&self.updated)),
                false,
            )?;
            restore.commit()?;
            restore.finish();
        } else {
            std::fs::remove_file(&self.path)?;
            sync_parent(&self.path)?;
        }
        self.committed = false;
        Ok(())
    }

    pub(crate) fn finish(mut self) {
        self.committed = false;
    }

    pub(crate) fn validate_updated(&self) -> Result<()> {
        ensure!(
            read_module_text(&self.path, super::MAX_MODULE_BYTES)? == self.updated,
            "module source changed after commit; external edits are preserved"
        );
        Ok(())
    }
}

impl Drop for LocalModuleSourceStage {
    fn drop(&mut self) {
        let _ = self.rollback();
        let _ = std::fs::remove_file(&self.temporary);
    }
}

fn sync_parent(path: &Path) -> Result<()> {
    #[cfg(not(unix))]
    let _ = path;
    #[cfg(unix)]
    std::fs::File::open(path.parent().context("module directory is unavailable")?)?.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn edits_check_fingerprints_and_rollback_without_overwriting_external_changes() {
        let root =
            std::env::temp_dir().join(format!("spike-source-edit-{:016x}", rand::random::<u64>()));
        std::fs::create_dir(&root).unwrap();
        let path = root.join("Example.sgmodule");
        std::fs::write(&path, "original").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        }
        let original = module_source_digest("original");
        assert!(LocalModuleSourceStage::prepare(&path, "updated", None, false).is_err());
        assert!(LocalModuleSourceStage::prepare(&path, "updated", None, true).is_err());
        let mut stage =
            LocalModuleSourceStage::prepare(&path, "updated", Some(&original), false).unwrap();
        std::fs::write(&path, "external").unwrap();
        assert!(stage.commit().is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "external");
        drop(stage);
        std::fs::write(&path, "original").unwrap();
        let mut stage =
            LocalModuleSourceStage::prepare(&path, "updated", Some(&original), false).unwrap();
        stage.commit().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o640
            );
        }
        stage.rollback().unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "original");
        drop(stage);
        let mut stage =
            LocalModuleSourceStage::prepare(&path, "updated", Some(&original), false).unwrap();
        stage.commit().unwrap();
        std::fs::write(&path, "external").unwrap();
        assert!(stage.rollback().is_err());
        drop(stage);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "external");
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn imports_publish_without_overwriting_and_rollback_removes_only_owned_content() {
        let root = std::env::temp_dir().join(format!(
            "spike-source-import-{:016x}",
            rand::random::<u64>()
        ));
        std::fs::create_dir(&root).unwrap();
        let path = root.join("Example.sgmodule");
        let mut stage = LocalModuleSourceStage::prepare(&path, "module", None, true).unwrap();
        std::fs::write(&path, "external").unwrap();
        assert!(stage.commit().is_err());
        drop(stage);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "external");
        std::fs::remove_file(&path).unwrap();
        let mut stage = LocalModuleSourceStage::prepare(&path, "module", None, true).unwrap();
        stage.commit().unwrap();
        stage.rollback().unwrap();
        assert!(!path.exists());
        drop(stage);
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 0);
        std::fs::remove_dir_all(root).unwrap();
    }
}
