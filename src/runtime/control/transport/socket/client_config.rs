use anyhow::{Context, Result, bail, ensure};
use spike_control_types::{
    CONTROL_LOCAL_CLIENT_FORMAT as FORMAT, ControlLocalClientConfig as ClientConfig,
};
use std::fs::{File, Metadata, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

const MAX_CONFIG_BYTES: u64 = 64 * 1024;

fn sibling(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

fn private_regular(metadata: &Metadata) -> bool {
    metadata.is_file()
        && metadata.mode() & 0o777 == 0o600
        && metadata.uid() == unsafe { libc::geteuid() }
        && metadata.nlink() == 1
}

fn same_file(left: &Metadata, right: &Metadata) -> bool {
    left.dev() == right.dev() && left.ino() == right.ino()
}

fn inspect_private(path: &Path) -> Result<Option<Metadata>> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) => {
            ensure!(
                private_regular(&metadata),
                "control client file is not an owner-only regular file"
            );
            Ok(Some(metadata))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).context("inspect control client file"),
    }
}

#[derive(Debug)]
struct Lock(File);

impl Drop for Lock {
    fn drop(&mut self) {
        if let Err(error) = self.0.unlock() {
            tracing::warn!(%error, "failed to release control client file lock");
        }
    }
}

#[derive(Debug)]
struct OwnedFile {
    path: PathBuf,
    metadata: Metadata,
}

impl Drop for OwnedFile {
    fn drop(&mut self) {
        if std::fs::symlink_metadata(&self.path)
            .is_ok_and(|current| current.is_file() && same_file(&current, &self.metadata))
        {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

#[derive(Debug)]
pub(super) struct OwnedClientConfig {
    // The published path is removed before releasing the lifetime lock.
    _file: OwnedFile,
    _lock: Lock,
}

impl OwnedClientConfig {
    pub(super) fn publish(
        socket: &Path,
        generation: &str,
        event_namespace: &str,
        password: Option<&str>,
    ) -> Result<Self> {
        let path = sibling(socket, ".client.json");
        let lock_path = sibling(&path, ".lock");
        inspect_private(&lock_path)?;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&lock_path)
            .context("open control client file lock")?;
        ensure!(
            private_regular(&file.metadata()?),
            "invalid control client file lock"
        );
        file.try_lock()
            .context("control client file already has an owner")?;
        let lock = Lock(file);
        let named = inspect_private(&lock_path)?.context("control client file lock disappeared")?;
        ensure!(
            same_file(&named, &lock.0.metadata()?),
            "control client file lock changed"
        );

        let previous = inspect_private(&path)?;
        if previous.is_some() {
            let mut bytes = Vec::new();
            OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(&path)?
                .take(MAX_CONFIG_BYTES + 1)
                .read_to_end(&mut bytes)?;
            ensure!(
                bytes.len() as u64 <= MAX_CONFIG_BYTES,
                "control client file exceeds size limit"
            );
            let old: ClientConfig = serde_json::from_slice(&bytes)
                .map_err(|_| anyhow::anyhow!("unrecognized existing control client file"))?;
            ensure!(
                old.format == FORMAT && old.schema_version == 1 && old.socket == socket,
                "refusing to replace an unrelated control client file"
            );
        }

        let config = ClientConfig {
            format: FORMAT.to_owned(),
            schema_version: 1,
            socket: socket.to_owned(),
            process_id: std::process::id(),
            event_namespace: event_namespace.to_owned(),
            startup_generation: generation.to_owned(),
            bearer: password.map(str::to_owned),
        };
        let bytes =
            serde_json::to_vec(&config).context("encode private control client configuration")?;
        ensure!(
            bytes.len() as u64 <= MAX_CONFIG_BYTES,
            "control client configuration exceeds size limit"
        );
        let pending = sibling(&path, ".pending");
        inspect_private(&pending)?;
        let mut output = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&pending)
            .context("open pending control client configuration")?;
        let metadata = output.metadata()?;
        ensure!(
            private_regular(&metadata),
            "invalid pending control client configuration"
        );
        let temporary = OwnedFile {
            path: pending.clone(),
            metadata,
        };
        output.set_len(0)?;
        output
            .write_all(&bytes)
            .context("write private control client configuration")?;
        output
            .sync_all()
            .context("sync private control client configuration")?;
        match (previous, inspect_private(&path)?) {
            (None, None) => {}
            (Some(old), Some(current)) if same_file(&old, &current) => {}
            _ => bail!("control client configuration changed during publication"),
        }
        std::fs::rename(&pending, &path).context("publish private control client configuration")?;
        let owned = OwnedFile {
            path,
            metadata: output.metadata()?,
        };
        drop(temporary);
        Ok(Self {
            _file: owned,
            _lock: lock,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    struct Root(PathBuf);

    impl Root {
        fn new() -> Self {
            let path = std::env::temp_dir()
                .join(format!("spike-client-file-{:032x}", rand::random::<u128>()));
            std::fs::create_dir(&path).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
            Self(path)
        }

        fn socket(&self) -> PathBuf {
            self.0.join("control.sock")
        }
        fn config(&self) -> PathBuf {
            sibling(&self.socket(), ".client.json")
        }
    }

    impl Drop for Root {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn private_configuration_round_trip_and_lifetime_ownership() {
        let root = Root::new();
        let owner = OwnedClientConfig::publish(
            &root.socket(),
            "startup-one",
            "process-one",
            Some("mock-secret=one"),
        )
        .unwrap();
        let bytes = std::fs::read(root.config()).unwrap();
        let config: ClientConfig = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(config.bearer.as_deref(), Some("mock-secret=one"));
        assert_eq!(config.startup_generation, "startup-one");
        assert_eq!(config.event_namespace, "process-one");
        assert_eq!(
            std::fs::metadata(root.config()).unwrap().mode() & 0o777,
            0o600
        );
        assert!(!format!("{owner:?}").contains("mock-secret"));
        assert!(
            OwnedClientConfig::publish(&root.socket(), "startup-two", "process-two", None).is_err()
        );
        assert_eq!(std::fs::read(root.config()).unwrap(), bytes);
        drop(owner);
        assert!(!root.config().exists());
        assert!(sibling(&root.config(), ".lock").exists());
    }

    #[test]
    fn cleanup_preserves_replacement_and_unrecognized_data() {
        let root = Root::new();
        let owner = OwnedClientConfig::publish(&root.socket(), "first", "first", None).unwrap();
        let moved = root.0.join("previous");
        std::fs::rename(root.config(), moved).unwrap();
        std::fs::write(root.config(), "operator-owned mock-secret").unwrap();
        std::fs::set_permissions(root.config(), std::fs::Permissions::from_mode(0o600)).unwrap();
        drop(owner);
        assert_eq!(
            std::fs::read_to_string(root.config()).unwrap(),
            "operator-owned mock-secret"
        );
        let error =
            OwnedClientConfig::publish(&root.socket(), "second", "second", None).unwrap_err();
        assert!(!format!("{error:#}").contains("mock-secret"));
        assert_eq!(
            std::fs::read_to_string(root.config()).unwrap(),
            "operator-owned mock-secret"
        );
    }

    #[test]
    fn rejected_slots_do_not_follow_links_or_open_fifos() {
        for suffix in ["", ".lock", ".pending"] {
            let root = Root::new();
            let target = root.0.join("outside");
            std::fs::write(&target, "untouched").unwrap();
            let path = sibling(&root.config(), suffix);
            symlink(&target, &path).unwrap();
            assert!(OwnedClientConfig::publish(&root.socket(), "first", "first", None).is_err());
            assert_eq!(std::fs::read_to_string(&target).unwrap(), "untouched");
            std::fs::remove_file(&path).unwrap();
            let c_path = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
            assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
            assert!(OwnedClientConfig::publish(&root.socket(), "first", "first", None).is_err());
        }
    }

    #[test]
    fn stale_recognized_configuration_can_be_republished() {
        let root = Root::new();
        let owner =
            OwnedClientConfig::publish(&root.socket(), "first", "old-process", None).unwrap();
        let bytes = std::fs::read(root.config()).unwrap();
        drop(owner);
        std::fs::write(root.config(), bytes).unwrap();
        std::fs::set_permissions(root.config(), std::fs::Permissions::from_mode(0o600)).unwrap();
        let _new =
            OwnedClientConfig::publish(&root.socket(), "first", "new-process", Some("mock-secret"))
                .unwrap();
        let config: ClientConfig =
            serde_json::from_slice(&std::fs::read(root.config()).unwrap()).unwrap();
        assert_eq!(config.event_namespace, "new-process");
        assert_eq!(config.bearer.as_deref(), Some("mock-secret"));
    }
}
